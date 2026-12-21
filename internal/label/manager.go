// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// Compile-time interface checks.
var (
	_ DNSVerifier = (*dns.Verifier)(nil)
)

// DNSVerifier checks mail DNS configuration.
type DNSVerifier interface {
	Verify(ctx context.Context, domain string, selectors []string) dns.Result
}

// DomainVerifier checks DID-to-domain control. When Verify fails,
// AtprotoConflict distinguishes another DID's _atproto record (action_required)
// from an absent record that may still be propagating (transient).
type DomainVerifier interface {
	Verify(ctx context.Context, did, domain string) (bool, string, error)
	AtprotoConflict(ctx context.Context, did, domain string) (conflictDID string, conflict bool)
}

// Compile-time check that the concrete domain verifier satisfies the interface.
var _ DomainVerifier = (*domain.Verifier)(nil)

// Outcome is the typed result of evaluating a single attestation. It drives the
// reconciler's status/failure_kind persistence and backoff cadence.
type Outcome int

const (
	// OutcomeVerified: domain control passed AND dns.Result.Pass(). → status=verified.
	OutcomeVerified Outcome = iota
	// OutcomeTransient: records plausibly still propagating (a DKIM/SPF/DMARC
	// record absent, _atproto absent, or a DNS lookup error). → fast backoff.
	OutcomeTransient
	// OutcomeActionRequired: cannot succeed without the user changing DNS
	// (_atproto names a different DID or SPF has +all).
	// → slow cadence, surfaced loudly.
	OutcomeActionRequired
)

func (o Outcome) String() string {
	switch o {
	case OutcomeVerified:
		return "verified"
	case OutcomeTransient:
		return "transient"
	case OutcomeActionRequired:
		return "action_required"
	default:
		return "unknown"
	}
}

// FailureKind maps a non-verified Outcome to the store's failure_kind column
// value ("transient" | "action_required"); OutcomeVerified maps to "".
func (o Outcome) FailureKind() string {
	switch o {
	case OutcomeTransient:
		return "transient"
	case OutcomeActionRequired:
		return "action_required"
	default:
		return ""
	}
}

// RateLimiter tracks global label creation rates.
type RateLimiter struct {
	mu       sync.Mutex
	perSec   int
	perHour  int
	perDay   int
	maxSec   int
	maxHour  int
	maxDay   int
	lastSec  time.Time
	lastHour time.Time
	lastDay  time.Time
}

// NewRateLimiter creates a rate limiter with the given maximums.
func NewRateLimiter(perSec, perHour, perDay int) *RateLimiter {
	now := time.Now()
	return &RateLimiter{
		maxSec:   perSec,
		maxHour:  perHour,
		maxDay:   perDay,
		lastSec:  now,
		lastHour: now,
		lastDay:  now,
	}
}

// Allow checks if a label creation is allowed and increments counters.
func (r *RateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()

	if now.Sub(r.lastSec) >= time.Second {
		r.perSec = 0
		r.lastSec = now
	}
	if now.Sub(r.lastHour) >= time.Hour {
		r.perHour = 0
		r.lastHour = now
	}
	if now.Sub(r.lastDay) >= 24*time.Hour {
		r.perDay = 0
		r.lastDay = now
	}

	if r.perSec >= r.maxSec || r.perHour >= r.maxHour || r.perDay >= r.maxDay {
		return false
	}

	r.perSec++
	r.perHour++
	r.perDay++
	return true
}

// PerDIDRateLimiter combines global rate limits with per-DID limits to prevent
// a single DID from exhausting the global allowance.
type PerDIDRateLimiter struct {
	mu        sync.Mutex
	global    *RateLimiter
	dids      map[string]*didWindow
	maxPerMin int
	cleanupAt time.Time
}

type didWindow struct {
	count       int
	windowStart time.Time
}

// NewPerDIDRateLimiter creates a combined limiter.
// globalPerSec/Hr/Day control total throughput; perDIDPerMin limits each DID.
func NewPerDIDRateLimiter(globalPerSec, globalPerHour, globalPerDay, perDIDPerMin int) *PerDIDRateLimiter {
	return &PerDIDRateLimiter{
		global:    NewRateLimiter(globalPerSec, globalPerHour, globalPerDay),
		dids:      make(map[string]*didWindow),
		maxPerMin: perDIDPerMin,
		cleanupAt: time.Now().Add(10 * time.Minute),
	}
}

// Allow checks both global and per-DID limits. Returns ("", true) on success
// or (reason, false) on rejection.
//
// Global is checked first to avoid burning per-DID tokens when the global
// limit is exhausted — a per-DID rejection wastes at most one global token
// (which resets every second), but the reverse would lock out legitimate DIDs
// for a full minute under global saturation.
//
// Empty DIDs are rejected up-front so a code path that lost the DID can't
// silently flood the global bucket via the implicit "" key. Callers
// must validate via did.Valid before reaching here, but defense in depth.
func (p *PerDIDRateLimiter) Allow(did string) (string, bool) {
	if did == "" {
		return "empty did", false
	}
	// Check global first
	if !p.global.Allow() {
		return "global rate limit", false
	}

	p.mu.Lock()
	now := time.Now()

	// Periodic cleanup of stale DID entries (every 10 min)
	if now.After(p.cleanupAt) {
		cutoff := now.Add(-2 * time.Minute)
		for d, w := range p.dids {
			if w.windowStart.Before(cutoff) {
				delete(p.dids, d)
			}
		}
		p.cleanupAt = now.Add(10 * time.Minute)
	}

	w, ok := p.dids[did]
	if !ok {
		w = &didWindow{windowStart: now}
		p.dids[did] = w
	}

	if now.Sub(w.windowStart) >= time.Minute {
		w.count = 0
		w.windowStart = now
	}

	if w.count >= p.maxPerMin {
		p.mu.Unlock()
		return "per-DID rate limit", false
	}

	w.count++
	p.mu.Unlock()

	return "", true
}

// didLockShards is the number of mutex shards guarding per-DID reconcile.
// A DID hashes to exactly one shard, so all operations for a given DID
// serialize while different DIDs proceed in parallel up to this fan-out.
// 256 keeps contention negligible at the labeler's DID cardinality without
// the unbounded-map growth of a per-DID lock registry.
const didLockShards = 256

// Manager verifies attestations and creates or negates labels.
//
// The labeler shares one Manager across ingest and background workers. Sharded
// locks serialize each DID's label read-modify-write operations, preventing
// duplicate labels, conflicting negations, and repeated rate charges. Different
// DIDs may share a shard. These locks protect only this process; multiple writers
// would need database transactions and a uniqueness constraint.
type Manager struct {
	signer            *Signer
	store             *store.Store
	dns               DNSVerifier
	domain            DomainVerifier
	limiter           *PerDIDRateLimiter
	reputation        ReputationQuerier
	reputationMetrics *ReputationMetrics

	// didLocks shards a per-DID mutex set. Held for the full duration of any
	// per-DID label read-modify-write so concurrent reconciles for the same
	// DID serialize rather than interleave.
	didLocks [didLockShards]sync.Mutex
}

// lockDID acquires the shard mutex for did and returns the unlock func. The
// lock is held across the entire read-modify-write so the active-set read and
// the resulting inserts are atomic with respect to other reconciles of the
// same DID.
func (m *Manager) lockDID(did string) func() {
	shard := &m.didLocks[didShard(did)]
	shard.Lock()
	return shard.Unlock
}

// didShard maps a DID to a shard index via FNV-1a. Deterministic so a given
// DID always hits the same shard.
func didShard(did string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(did); i++ {
		h ^= uint32(did[i])
		h *= 16777619
	}
	return h % didLockShards
}

// NewManager creates a label manager with rate limiting.
// Global: 5/sec, 5000/hr, 50000/day. Per-DID: 10/min.
func NewManager(signer *Signer, store *store.Store, dns DNSVerifier, domain DomainVerifier) *Manager {
	return &Manager{
		signer:  signer,
		store:   store,
		dns:     dns,
		domain:  domain,
		limiter: NewPerDIDRateLimiter(5, 5000, 50000, 10),
	}
}

// SetReputationQuerier configures the reputation data source for
// clean-sender label computation. When nil (default), clean-sender
// labels are not emitted — back-compatible with deployments that
// have no relay reputation endpoint configured.
func (m *Manager) SetReputationQuerier(q ReputationQuerier) {
	m.reputation = q
}

// ProcessAttestation verifies a single attestation's domain control and DNS,
// classifies the result into a typed Outcome, persists the full verification
// state (status/failure_kind/last_error, keeping the legacy verified bool in
// lock-step), then reconciles all labels for the DID based on the full set of
// verified attestations.
//
// It returns the Outcome and a human-readable reason for logging/metrics. The
// state write goes through store.UpdateVerificationState so every caller (the
// reconciler, jetstream events, manual reverify) converges on the same machine.
// attempt_count is NOT touched here — the reconciler owns backoff bookkeeping
// and computes next_check_at; ProcessAttestation preserves the existing
// attempt_count so an inline call (e.g. on a jetstream event) doesn't reset it.
//
// Idempotent: re-running with the same world state produces the same status and
// the same labels (ReconcileLabels is a desired-vs-active diff).
func (m *Manager) ProcessAttestation(ctx context.Context, att *store.Attestation) (Outcome, string, error) {
	// Validate inputs
	if err := ValidateAttestation(att.DID, att.Domain, att.DKIMSelectors); err != nil {
		log.Printf("invalid attestation from did_hash=%s: %v", loghash.ForLog(att.DID), err)
		return OutcomeTransient, "invalid attestation", nil // Drop invalid attestations silently
	}

	outcome, reason, err := m.evaluate(ctx, att)
	if err != nil {
		return OutcomeTransient, "", err
	}

	// Hold the DID lock across the verification-state write and label changes.
	// Use the locked helper below; ReconcileLabels would acquire the lock again.
	unlock := m.lockDID(att.DID)
	defer unlock()

	st := store.VerificationState{
		AttemptCount: att.AttemptCount, // preserved; reconciler owns backoff bookkeeping
		NextCheckAt:  att.NextCheckAt,  // preserved; reconciler overwrites after this returns
	}
	if outcome == OutcomeVerified {
		st.Status = "verified"
	} else {
		st.Status = "failed"
		st.FailureKind = outcome.FailureKind()
		st.LastError = reason
	}
	if err := m.store.UpdateVerificationState(ctx, att, st); err != nil {
		return outcome, reason, err
	}

	if err := m.reconcileLabelsLocked(ctx, att.DID); err != nil {
		return outcome, reason, err
	}
	return outcome, reason, nil
}

// evaluate runs domain control + DNS checks and classifies the result. It is
// pure with respect to the store (no writes) so it is easy to reason about and
// test; ProcessAttestation owns persistence.
func (m *Manager) evaluate(ctx context.Context, att *store.Attestation) (Outcome, string, error) {
	domainOK, method, err := m.domain.Verify(ctx, att.DID, att.Domain)
	if err != nil {
		return OutcomeTransient, "", err
	}

	if !domainOK {
		// Distinguish a conflicting record (action_required) from an absent record
		// that may still be propagating (transient).
		if other, conflict := m.domain.AtprotoConflict(ctx, att.DID, att.Domain); conflict {
			reason := "domain control: _atproto." + att.Domain + " names a different DID (" +
				loghash.ForLog(other) + ") — remove or correct that record to claim this domain"
			log.Printf("domain control collision for did_hash=%s on %s: _atproto names other_hash=%s",
				loghash.ForLog(att.DID), att.Domain, loghash.ForLog(other))
			return OutcomeActionRequired, reason, nil
		}
		reason := "domain control: no proof yet for " + att.Domain + " (handle, _atmos-control, or _atproto) — records may still be propagating"
		log.Printf("domain control not yet proven for did_hash=%s on %s", loghash.ForLog(att.DID), att.Domain)
		return OutcomeTransient, reason, nil
	}
	log.Printf("domain control verified for did_hash=%s on %s (method: %s)", loghash.ForLog(att.DID), att.Domain, method)

	dnsResult := m.dns.Verify(ctx, att.Domain, att.DKIMSelectors)
	if !dnsResult.Pass() {
		outcome := classifyDNSFailures(dnsResult.Failures)
		reason := strings.Join(dnsResult.Failures, "; ")
		log.Printf("DNS verification failed for %s (outcome=%s): %v", att.Domain, outcome, dnsResult.Failures)
		return outcome, reason, nil
	}

	return OutcomeVerified, "verified via " + method, nil
}

// classifyDNSFailures maps dns.Result.Failures (gating SPF/DKIM/DMARC only; MX
// is ignored, mirroring Result.Pass) to an Outcome:
//
//   - SPF "+all" is structurally insecure and never self-heals → action_required.
//   - everything else (no record / missing / lookup error) is plausibly still
//     propagating → transient.
//
// action_required dominates: if any failure is +all, the whole result is
// action_required even if other records are merely absent.
func classifyDNSFailures(failures []string) Outcome {
	for _, f := range failures {
		if strings.Contains(f, "+all") {
			return OutcomeActionRequired
		}
	}
	return OutcomeTransient
}

// ReconcileLabels computes the desired label set from ALL verified attestations
// for a DID, then creates missing labels and negates excess ones.
//
// This handles multi-domain correctly: if a DID has domains A (verified) and B
// (failed), the label stays active because A still supports it. Labels are only
// negated when NO attestation supports them.
func (m *Manager) ReconcileLabels(ctx context.Context, did string) error {
	// Direct callers acquire the DID lock here. ProcessAttestation already holds
	// it and uses reconcileLabelsLocked to avoid locking twice.
	unlock := m.lockDID(did)
	defer unlock()
	return m.reconcileLabelsLocked(ctx, did)
}

// reconcileLabelsLocked is the unlocked core of ReconcileLabels. The caller
// MUST hold the per-DID lock (via lockDID) for the DID being reconciled.
func (m *Manager) reconcileLabelsLocked(ctx context.Context, did string) error {
	return m.reconcileLabelsModeLocked(ctx, did, reconcileAll)
}

// ReconcileReputation changes only clean-sender. Both existing authorization
// labels must still be active; stored attestations alone cannot undo a PLC
// tombstone or another explicit withdrawal during a periodic reputation pass.
func (m *Manager) ReconcileReputation(ctx context.Context, did string) error {
	// A periodic pass must not wait past its budget behind DNS or PLC work.
	// Retry this subject on the next traversal if its shard is already busy.
	shard := &m.didLocks[didShard(did)]
	if !shard.TryLock() {
		return fmt.Errorf("reputation subject busy; retry next sweep")
	}
	defer shard.Unlock()
	return m.reconcileLabelsModeLocked(ctx, did, reconcileReputation)
}

// RevokeDomain withdraws only labels that lost their supporting domain. A
// different selector identifies a new enrollment, including during a late retry.
func (m *Manager) RevokeDomain(ctx context.Context, did, domain, selector string) error {
	unlock := m.lockDID(did)
	defer unlock()
	if err := m.store.RevokeDomain(ctx, did, domain, selector); err != nil {
		return err
	}
	return m.reconcileLabelsModeLocked(ctx, did, reconcileRemovedDomain)
}

// RemoveAttestation handles a record deletion observed through Jetstream.
func (m *Manager) RemoveAttestation(ctx context.Context, did, rkey string) error {
	unlock := m.lockDID(did)
	defer unlock()
	if err := m.store.DeleteAttestationByRKey(ctx, did, rkey); err != nil {
		return err
	}
	return m.reconcileLabelsModeLocked(ctx, did, reconcileRemovedDomain)
}

// RemoveCheckedAttestation applies a PDS deletion to the enrollment that was checked.
func (m *Manager) RemoveCheckedAttestation(ctx context.Context, att *store.Attestation) error {
	unlock := m.lockDID(att.DID)
	defer unlock()
	deleted, err := m.store.DeleteCheckedAttestation(ctx, att)
	if err != nil || !deleted {
		return err
	}
	return m.reconcileLabelsModeLocked(ctx, att.DID, reconcileRemovedDomain)
}

type reconcileMode int

const (
	reconcileAll reconcileMode = iota
	reconcileReputation
	reconcileRemovedDomain
)

func (m *Manager) reconcileLabelsModeLocked(ctx context.Context, did string, mode reconcileMode) error {
	// Revoked DIDs require an empty label set even if stale attestations remain.
	// The insert trigger blocks new records; this check also prevents existing
	// records from supporting new labels and negates any active labels.
	revoked, err := m.store.IsRevoked(ctx, did)
	if err != nil {
		return fmt.Errorf("reconcile: check revoked: %w", err)
	}

	// Get all attestations for this DID to compute desired labels
	atts, err := m.store.GetAttestationsForDID(ctx, did)
	if err != nil {
		return err
	}

	wantVerified := false
	wantRelay := false
	if !revoked {
		for _, a := range atts {
			if a.Verified {
				wantVerified = true
				if a.RelayMember {
					wantRelay = true
				}
			}
		}
	}

	// Get current active labels
	active, err := m.store.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		return err
	}
	activeVals := map[string]bool{}
	for _, l := range active {
		activeVals[l.Val] = true
	}

	if mode == reconcileReputation && (!activeVals["relay-member"] || !activeVals["verified-mail-operator"]) {
		wantRelay = false
	}
	desired := map[string]bool{}
	if wantVerified {
		desired["verified-mail-operator"] = true
	}
	if wantRelay {
		desired["relay-member"] = true
		if mode == reconcileRemovedDomain {
			desired["clean-sender"] = activeVals["clean-sender"]
		} else if m.reputation != nil {
			since := time.Now().Add(-30 * 24 * time.Hour)
			rep, err := m.reputation.SenderReputation(ctx, did, since)
			if err != nil {
				log.Printf("clean-sender: reputation unavailable for did_hash=%s; withholding endorsement", loghash.ForLog(did))
			}
			if m.reputationMetrics != nil {
				effect := "unavailable"
				if err != nil {
					effect = "error"
				} else if rep != nil {
					effect = rep.Sentinel.Effect(time.Now())
				}
				m.reputationMetrics.Decisions.WithLabelValues(effect).Inc()
			}
			if computeCleanSender(rep, err) {
				desired["clean-sender"] = true
			}
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)

	// Create missing labels
	for val := range desired {
		if mode == reconcileReputation && val != "clean-sender" {
			continue
		}
		if mode == reconcileRemovedDomain || activeVals[val] {
			continue
		}
		if reason, ok := m.limiter.Allow(did); !ok {
			return fmt.Errorf("%s exceeded, dropping label %q for did_hash=%s", reason, val, loghash.ForLog(did))
		}
		signed, err := m.signer.SignLabel(m.signer.DID(), did, val, now, false)
		if err != nil {
			return err
		}
		if _, err := m.store.InsertLabel(ctx, signedToStoreLabel(signed)); err != nil {
			return err
		}
		log.Printf("applied label %q to did_hash=%s", val, loghash.ForLog(did))
	}

	// Negate labels that are no longer desired
	for _, l := range active {
		if mode == reconcileReputation && l.Val != "clean-sender" {
			continue
		}
		if mode == reconcileRemovedDomain && l.Val != "verified-mail-operator" && l.Val != "relay-member" && l.Val != "clean-sender" {
			continue
		}
		if desired[l.Val] {
			continue
		}
		signed, err := m.signer.SignLabel(m.signer.DID(), l.URI, l.Val, now, true)
		if err != nil {
			return err
		}
		if _, err := m.store.InsertLabel(ctx, signedToStoreLabel(signed)); err != nil {
			return err
		}
		log.Printf("negated label %q on did_hash=%s", l.Val, loghash.ForLog(did))
	}

	return nil
}

// NegateAllLabelsForDID issues neg=true for every currently-active label on
// the given DID, regardless of whether the underlying attestations are still
// verified. Used by the PLC tombstone checker when a member's DID has
// been deactivated on PLC — the labels need to come down even though the
// reverify scheduler's domain.Verify might still pass briefly via cached
// PDS records.
//
// This is the only path that negates labels without going through
// ReconcileLabels — every other negation is driven by the desired-vs-active
// diff. Be deliberate about adding new callers; ReconcileLabels remains the
// preferred entry point for any state-driven label change.
//
// Per-DID rate-limit applies: a tombstoned DID with many labels could
// exhaust the per-DID budget mid-loop, in which case we return the partial-
// progress error and the next tombstone-check pass will finish the job.
func (m *Manager) NegateAllLabelsForDID(ctx context.Context, did, reason string) error {
	if did == "" {
		return fmt.Errorf("NegateAllLabelsForDID: empty did")
	}
	// Prevent label creation and negation from interleaving for the same DID.
	unlock := m.lockDID(did)
	defer unlock()
	active, err := m.store.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		return err
	}
	if len(active) == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, l := range active {
		if r, ok := m.limiter.Allow(did); !ok {
			return fmt.Errorf("%s exceeded mid-NegateAll on did_hash=%s after %d/%d labels (reason=%q)",
				r, loghash.ForLog(did), 0, len(active), reason)
		}
		signed, err := m.signer.SignLabel(m.signer.DID(), l.URI, l.Val, now, true)
		if err != nil {
			return err
		}
		if _, err := m.store.InsertLabel(ctx, signedToStoreLabel(signed)); err != nil {
			return err
		}
		log.Printf("negated label %q on did_hash=%s reason=%s", l.Val, loghash.ForLog(did), reason)
	}
	return nil
}

func signedToStoreLabel(s *SignedLabel) *store.Label {
	return &store.Label{
		Src:     s.Src,
		URI:     s.URI,
		Val:     s.Val,
		Cts:     s.Cts,
		Neg:     s.Neg,
		Sig:     s.Sig,
		RawCBOR: s.RawCBOR,
	}
}
