// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"golang.org/x/sync/singleflight"
)

const defaultOspreyEnforcerTTL = 5 * time.Minute

// defaultOspreyEnforcerMaxStaleAge caps how long a cached label
// result can be served past its fresh-TTL when Osprey is unreachable.
// 1 hour — long enough that brief Osprey outages don't disrupt sends,
// short enough that revoked or newly-applied auto_suspended labels
// can't persist indefinitely.
const defaultOspreyEnforcerMaxStaleAge = 1 * time.Hour

// OspreyEnforcer checks whether a DID has been assigned the auto_suspended
// label by Osprey (the T&S rules engine). It is used inline at send time as an
// additional enforcement layer on top of the relay's own bounce-based suspension.
//
// Behaviour:
//   - On cache hit within TTL: serve cached result immediately.
//   - On cache miss or TTL expired, Osprey reachable: fetch fresh, update cache.
//   - On Osprey unreachable: serve stale cached result if available (fail-stale).
//     Only fail-open (allow send) when there is no cached entry at all.
//
// This "fail-stale" policy prevents a network partition from simultaneously
// unblocking all Osprey-suspended senders, while allowing new DIDs that have
// never been checked to continue sending (they have no suspension history).
//
// Concurrent expired-cache lookups for the same DID are coalesced via
// singleflight to avoid thundering-herd amplification on Osprey.
type OspreyEnforcer struct {
	apiURL string
	client *http.Client
	ttl    time.Duration

	// maxStaleAge caps the total age (since fetch) of a cached result that
	// fail-stale will serve when Osprey is unreachable. Beyond this age, the
	// cached entry is treated as a cold cache and failClosedOnColdCache
	// decides what to do (default: reject sends with ErrOspreyColdCache).
	//
	// Without this, a revoked auto_suspended label could persist
	// indefinitely while Osprey is down, and a newly-applied
	// auto_suspended label couldn't propagate because the relay would
	// keep serving the older cached result.
	maxStaleAge time.Duration

	mu    sync.RWMutex
	cache map[string]*ospreyEntry
	// snapshotMu serializes snapshot writes with mutation invalidation markers.
	// A crash between a Kafka mutation and the next periodic snapshot must not
	// resurrect a permissive pre-mutation cache entry on restart.
	snapshotMu sync.Mutex

	// reviewingDIDs counts in-flight operator reviews per DID and
	// reviewsInFlight counts all of them. Both are protected by mu. A snapshot
	// must not checkpoint a DID under review and must keep the dirty marker
	// while any review is in flight: label-api may commit the clear after the
	// snapshot is written but before the POST reply is handled.
	reviewingDIDs   map[string]int
	reviewsInFlight int

	flight singleflight.Group

	// failClosedOnColdCache, when true (default), rejects sends with
	// an error when Osprey is unreachable AND no cached entry exists.
	// Without this, a relay restart followed by an Osprey outage
	// allows every new DID to send unsuspended for the duration of
	// the outage — even DIDs Osprey would have flagged on a healthy
	// query.
	failClosedOnColdCache bool

	// coldCacheRecorder counts fail-open vs fail-closed decisions on
	// cold cache + Osprey unreachable so operators can graph how
	// often the dangerous branch fires. Optional.
	coldCacheRecorder ColdCacheRecorder

	// snapshotPath, when non-empty, names a JSON file used to
	// persist the cache across restarts. The most-common cause of
	// a cold cache (relay restart with Osprey still healthy) is
	// addressed by reading this file on startup; the fail-closed
	// path above is the safety net for the rarer case.
	snapshotPath string
}

// ColdCacheRecorder is the narrow interface used to count fail-open
// vs fail-closed decisions. nil-safe.
type ColdCacheRecorder interface {
	IncColdCacheDecision(decision string)
}

// ErrOspreyColdCache is returned by GetPolicy when the cache is empty
// for a DID, Osprey is unreachable, and failClosedOnColdCache is true.
// Callers translate this into a 451 SMTP deferral.
var ErrOspreyColdCache = errors.New("osprey: cold cache and broker unreachable")

type ospreyEntry struct {
	details   map[string]OspreyLabelDetail
	expiresAt time.Time
	// labelExpires holds each finite policy label's own expiry (kept at full
	// precision), so one label expiring during an outage drops only that
	// label instead of discarding every remaining block.
	labelExpires map[string]time.Time
	// activeLabels captures which labels Osprey currently has in status=1
	// (active) for the DID. Lookup is O(1) per label name. We store the
	// set (not a bool per label) so adding a new label-aware policy
	// doesn't require invalidating the cache.
	activeLabels map[string]struct{}
	fetchedAt    time.Time
	// mutationAsOf orders independent label mutations by their durable Kafka
	// position. Producer timestamps and local query times are deliberately not
	// compared: spool replay can deliver an old producer timestamp after Osprey
	// applies the corresponding state change.
	mutationAsOf map[string]PolicyMutationPosition
	// complete is true only when activeLabels came from an authoritative
	// full Osprey query or snapshot. Mutation-only entries are useful for
	// notification projection and ordering but can never satisfy the send path.
	complete bool
	// projectionKnown stays true when a formerly authoritative label set is
	// invalidated for the send path. It lets a multi-label Kafka action describe
	// its composite member-visible state without making that state cache-fresh.
	projectionKnown bool
	// revision changes whenever this process integrates an authoritative
	// snapshot or a Kafka mutation. A full query records the revision it
	// started from and may replace the cache only if no mutation landed while
	// the HTTP request was in flight.
	revision uint64
}

// LabelPolicy captures the composite sending policy derived from a DID's
// current Osprey labels. Generated by GetPolicy; applied by the SMTP
// accept path. Each field is computed from one or more labels so the
// mapping lives in one place and not sprinkled through the send code.
type LabelPolicy struct {
	LabelDetails map[string]OspreyLabelDetail
	// Suspended is true if the relay should reject the session with 550.
	// Set by the auto_suspended label (from rules like ExtremeVelocity or
	// CriticalBounceRate).
	Suspended bool
	// SuspendReason is a short operator-facing string when Suspended is true.
	SuspendReason string
	// DomainSpraySuspended is the precise Osprey block created by the
	// ExtremeSpray rule. It is deliberately distinct from Suspended so an
	// operator-approved enterprise sender can bypass only this traffic-shape
	// guard, never a bounce- or compromise-driven auto_suspended label.
	DomainSpraySuspended bool
	// ContentSpraySuspended blocks repeated-content traffic, with the same
	// enterprise exception as DomainSpraySuspended.
	ContentSpraySuspended bool
	// ComplaintReceived holds Inbox sending until an operator clears the
	// label in Osprey. It does not block Builders submissions.
	ComplaintReceived bool
	// SkipWarming tells the relay to use the member's full configured
	// hourly/daily limits regardless of member age. Set by highly_trusted.
	SkipWarming bool
	// HourlyLimitMultiplier scales the effective hourly limit. 1.0 is the
	// default. 0.5 means "halve the limit" (used when a warming-period
	// burst is detected). Multiplicative so future labels can compose.
	HourlyLimitMultiplier float64
}

// PolicyMutationPosition gives a label mutation a stable identity and total
// order. Osprey timestamps can have only second precision, so they cannot by
// themselves distinguish two opposite transitions emitted in the same second.
// The Kafka position and ActionID keep exact replays idempotent while allowing
// a later transition with the same timestamp to take effect.
type PolicyMutationPosition struct {
	ObservedAt    time.Time `json:"observed_at"`
	HasKafkaOrder bool      `json:"has_kafka_order,omitempty"`
	ActionID      int64     `json:"action_id,omitempty"`
	KafkaOffset   int64     `json:"kafka_offset,omitempty"`
	MutationIndex int       `json:"mutation_index,omitempty"`
}

func comparePolicyMutationPosition(a, b PolicyMutationPosition) int {
	if a.HasKafkaOrder != b.HasKafkaOrder {
		if a.HasKafkaOrder {
			return 1
		}
		return -1
	}
	if a.HasKafkaOrder {
		if a.KafkaOffset != b.KafkaOffset {
			if a.KafkaOffset < b.KafkaOffset {
				return -1
			}
			return 1
		}
		if a.MutationIndex < b.MutationIndex {
			return -1
		}
		if a.MutationIndex > b.MutationIndex {
			return 1
		}
		if a.ActionID != b.ActionID {
			if a.ActionID < b.ActionID {
				return -1
			}
			return 1
		}
		return 0
	}
	// Legacy snapshots did not persist Kafka identity. Timestamp ordering is
	// retained only as a backward-compatible fallback between two such entries.
	if a.ObservedAt.Before(b.ObservedAt) {
		return -1
	}
	if a.ObservedAt.After(b.ObservedAt) {
		return 1
	}
	if a.ActionID != b.ActionID {
		if a.ActionID < b.ActionID {
			return -1
		}
		return 1
	}
	return 0
}

// PolicyBlocksAccount applies the narrow enterprise traffic-shape exception.
// Generic suspension remains unconditional; only the dedicated traffic-shape
// guard may be bypassed by an operator-approved enterprise sender.
func PolicyBlocksAccount(policy *LabelPolicy, accountClass string) bool {
	if policy == nil {
		return false
	}
	if policy.Suspended {
		return true
	}
	return (policy.DomainSpraySuspended || policy.ContentSpraySuspended) && accountClass != relaystore.AccountClassEnterprise
}

// defaultPolicy is the policy returned when a DID has no active Osprey
// labels — the relay applies its own limits and warming curve as usual.
func defaultPolicy() *LabelPolicy {
	return &LabelPolicy{HourlyLimitMultiplier: 1.0}
}

// NewOspreyEnforcer creates an enforcer that queries the Osprey UI API.
// apiURL is the base URL, e.g. "https://osprey-api.example.com".
//
// Defaults to fail-CLOSED on cold cache (no entry + Osprey unreachable)
// — a regression from the legacy fail-open behavior, deliberately
// chosen because the cold-cache+outage window is exactly when an
// attacker can register a new DID and burn reputation before Osprey
// labels arrive. Operators can opt back into fail-open via
// SetFailClosedOnColdCache(false) if the security tradeoff doesn't
// match their environment.
func NewOspreyEnforcer(apiURL string, client *http.Client) *OspreyEnforcer {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &OspreyEnforcer{
		apiURL:                apiURL,
		client:                client,
		ttl:                   defaultOspreyEnforcerTTL,
		maxStaleAge:           defaultOspreyEnforcerMaxStaleAge,
		cache:                 make(map[string]*ospreyEntry),
		failClosedOnColdCache: true,
	}
}

// SetMaxStaleAge controls how long fail-stale (serving cached labels
// when Osprey is unreachable) is willing to serve a result past its
// fresh-TTL. Past this age, the cached entry is treated as cold cache
// and the failClosedOnColdCache policy applies. Default is 1 hour.
// Pass 0 to disable the cap (legacy unlimited fail-stale behavior).
func (e *OspreyEnforcer) SetMaxStaleAge(d time.Duration) {
	e.maxStaleAge = d
}

// SetFailClosedOnColdCache controls the cold-cache fallback. true =
// reject sends with ErrOspreyColdCache when no entry exists and the
// broker is unreachable; false = legacy fail-open behavior.
func (e *OspreyEnforcer) SetFailClosedOnColdCache(v bool) {
	e.failClosedOnColdCache = v
}

// SetColdCacheRecorder wires a metric recorder for cold-cache decisions.
func (e *OspreyEnforcer) SetColdCacheRecorder(r ColdCacheRecorder) {
	e.coldCacheRecorder = r
}

// SetSnapshotPath enables on-disk cache persistence. Snapshots are
// written periodically by Snapshot() and read by LoadSnapshot() on
// startup so a relay restart doesn't reset the cache to empty —
// which is the load-bearing concern for cold-cache safety. Pass an empty string
// to disable.
func (e *OspreyEnforcer) SetSnapshotPath(path string) {
	e.snapshotPath = path
}

// snapshotEntry is the on-disk representation. Keeps fetchedAt as
// RFC3339 so a manual operator can read the file without code.
type snapshotEntry struct {
	Labels        []string                          `json:"labels"`
	FetchedAt     string                            `json:"fetched_at"`
	ExpiresAt     string                            `json:"expires_at,omitempty"`
	LabelExpires  map[string]string                 `json:"label_expires,omitempty"`
	Details       map[string]OspreyLabelDetail      `json:"label_details,omitempty"`
	MutationAsOf  map[string]string                 `json:"mutation_as_of,omitempty"`
	MutationOrder map[string]PolicyMutationPosition `json:"mutation_order,omitempty"`
}

// Snapshot writes the in-memory cache to snapshotPath atomically.
// Safe to call concurrently with reads; takes a brief write lock.
// No-op when snapshotPath is empty.
func (e *OspreyEnforcer) Snapshot() error {
	if e.snapshotPath == "" {
		return nil
	}
	e.snapshotMu.Lock()
	defer e.snapshotMu.Unlock()
	return e.snapshotLocked()
}

func (e *OspreyEnforcer) snapshotLocked() error {
	if e.snapshotPath == "" {
		return nil
	}
	e.mu.RLock()
	out := make(map[string]snapshotEntry, len(e.cache))
	for did, entry := range e.cache {
		if !entry.complete || e.reviewingDIDs[did] > 0 {
			continue
		}
		labels := make([]string, 0, len(entry.activeLabels))
		for l := range entry.activeLabels {
			labels = append(labels, l)
		}
		mutations := make(map[string]string, len(entry.mutationAsOf))
		orders := make(map[string]PolicyMutationPosition, len(entry.mutationAsOf))
		for label, position := range entry.mutationAsOf {
			position.ObservedAt = position.ObservedAt.UTC()
			mutations[label] = position.ObservedAt.Format(time.RFC3339Nano)
			orders[label] = position
		}
		expiresAt := ""
		if !entry.expiresAt.IsZero() {
			expiresAt = entry.expiresAt.UTC().Format(time.RFC3339Nano)
		}
		var details map[string]OspreyLabelDetail
		if len(entry.details) > 0 {
			details = make(map[string]OspreyLabelDetail, len(entry.details))
			for name, detail := range entry.details {
				if _, active := entry.activeLabels[name]; active {
					// Persist lifecycle times only; operator evidence stays out of the snapshot file.
					detail.Reason = ""
					details[name] = detail
				}
			}
		}
		var labelExpires map[string]string
		for name, end := range entry.labelExpires {
			if _, active := entry.activeLabels[name]; !active || end.IsZero() {
				continue
			}
			if labelExpires == nil {
				labelExpires = make(map[string]string)
			}
			labelExpires[name] = end.UTC().Format(time.RFC3339Nano)
		}
		out[did] = snapshotEntry{
			Labels: labels, FetchedAt: entry.fetchedAt.UTC().Format(time.RFC3339Nano),
			ExpiresAt: expiresAt, LabelExpires: labelExpires, Details: details,
			MutationAsOf: mutations, MutationOrder: orders,
		}
	}
	reviewsInFlight := e.reviewsInFlight
	e.mu.RUnlock()

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	tmp := e.snapshotPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, e.snapshotPath); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	// Keep the marker while a review is in flight: its POST may commit after
	// this snapshot is written, and a restart must not restore the entry.
	if reviewsInFlight == 0 {
		if err := os.Remove(e.snapshotPath + ".dirty"); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("clear dirty marker: %w", err)
		}
	}
	return nil
}

func (e *OspreyEnforcer) markSnapshotDirtyLocked() error {
	if e.snapshotPath == "" {
		return nil
	}
	if err := os.WriteFile(e.snapshotPath+".dirty", []byte("policy mutation requires authoritative refresh\n"), 0o600); err != nil {
		return fmt.Errorf("write dirty marker: %w", err)
	}
	return nil
}

// LoadSnapshot populates the cache from snapshotPath. Entries whose
// fetchedAt is older than 2*ttl are discarded — they would be served
// stale and we'd rather force a fresh query than serve a week-old
// label set. Missing file is not an error (first start). Returns
// the number of entries loaded.
func (e *OspreyEnforcer) LoadSnapshot() (int, error) {
	if e.snapshotPath == "" {
		return 0, nil
	}
	if _, err := os.Stat(e.snapshotPath + ".dirty"); err == nil {
		return 0, fmt.Errorf("snapshot invalidated by an uncheckpointed policy mutation")
	} else if !os.IsNotExist(err) {
		return 0, fmt.Errorf("stat dirty marker: %w", err)
	}
	data, err := os.ReadFile(e.snapshotPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read snapshot: %w", err)
	}
	var raw map[string]snapshotEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return 0, fmt.Errorf("unmarshal: %w", err)
	}
	cutoff := time.Now().Add(-2 * e.ttl)
	loaded := 0
	e.mu.Lock()
	for did, se := range raw {
		fetched, err := time.Parse(time.RFC3339Nano, se.FetchedAt)
		if err != nil || fetched.Before(cutoff) {
			continue
		}
		set := make(map[string]struct{}, len(se.Labels))
		for _, l := range se.Labels {
			set[l] = struct{}{}
		}
		mutations := make(map[string]PolicyMutationPosition, len(se.MutationAsOf)+len(se.MutationOrder))
		for label, rawTimestamp := range se.MutationAsOf {
			observedAt, err := time.Parse(time.RFC3339Nano, rawTimestamp)
			if err != nil {
				continue
			}
			mutations[label] = PolicyMutationPosition{ObservedAt: observedAt.UTC()}
		}
		for label, position := range se.MutationOrder {
			if position.ObservedAt.IsZero() {
				continue
			}
			position.ObservedAt = position.ObservedAt.UTC()
			mutations[label] = position
		}
		details := make(map[string]OspreyLabelDetail, len(se.Details))
		for name, detail := range se.Details {
			if _, active := set[name]; active {
				details[name] = detail
			}
		}
		// Prefer the full-precision per-label expiries. Older snapshots only
		// recorded the earliest expiry plus second-precision details; derive
		// per-label expiries from those details as a fallback.
		labelExpires := make(map[string]time.Time)
		for name, raw := range se.LabelExpires {
			if _, active := set[name]; !active {
				continue
			}
			if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				labelExpires[name] = parsed.UTC()
			}
		}
		fromMap := len(labelExpires) > 0
		if !fromMap {
			for name, detail := range details {
				if !isPolicyLabel(name) || detail.ExpiresAt == "" {
					continue
				}
				if parsed, err := time.Parse(time.RFC3339Nano, detail.ExpiresAt); err == nil {
					labelExpires[name] = parsed.UTC()
				}
			}
		}
		var expiresAt time.Time
		if fromMap {
			for name, end := range labelExpires {
				if isPolicyLabel(name) && (expiresAt.IsZero() || end.Before(expiresAt)) {
					expiresAt = end
				}
			}
		} else if se.ExpiresAt != "" {
			// Older snapshots recorded the earliest expiry across every
			// label. Only a policy label's expiry bounds the cached decision.
			policy := false
			for label := range set {
				if isPolicyLabel(label) {
					policy = true
					break
				}
			}
			if policy {
				if parsed, err := time.Parse(time.RFC3339Nano, se.ExpiresAt); err == nil {
					expiresAt = parsed.UTC()
				}
			}
		}
		if len(labelExpires) == 0 {
			labelExpires = nil
		}
		e.cache[did] = &ospreyEntry{
			activeLabels: set, fetchedAt: fetched, expiresAt: expiresAt, labelExpires: labelExpires, details: details,
			mutationAsOf: mutations, complete: true, projectionKnown: true,
		}
		loaded++
	}
	e.mu.Unlock()
	return loaded, nil
}

// ospreyLabelsResponse is the shape returned by
// GET /entities/labels?entity_type=SenderDID&entity_id=<did>.
type ospreyLabelsResponse struct {
	Labels map[string]ospreyLabelState `json:"labels"`
}

type ospreyLabelState struct {
	Status  int             `json:"status"` // 1 = active
	Reasons json.RawMessage `json:"reasons"`
}

// GetPolicy returns the effective sending policy for a DID derived from its
// current Osprey labels.
//
// Fail-stale: if Osprey is unreachable and a previous result is
// cached, that cached label set is used.
//
// Cold cache + Osprey unreachable: returns ErrOspreyColdCache when
// failClosedOnColdCache is true (default). Operators
// who prefer the legacy fail-open behavior can call
// SetFailClosedOnColdCache(false), which restores the previous path
// of returning defaultPolicy with no error.
func (e *OspreyEnforcer) GetPolicy(ctx context.Context, did string) (*LabelPolicy, error) {
	if e == nil {
		return defaultPolicy(), nil
	}
	labels, _, err := e.activeLabelsFor(ctx, did, false)
	if err != nil {
		// activeLabelsFor only returns errors for the cold-cache
		// fail-closed path; transient lookup failures already fall
		// back to stale cache silently. Surface the typed error so
		// the SMTP layer can return 451 to the client.
		return defaultPolicy(), err
	}
	return e.policyWithEvidence(did, labels), nil
}

// GetPolicyAuthoritative returns the effective sending policy after querying
// Osprey even when a complete cache entry is still within its normal TTL.
// Unlike GetPolicy, it never serves stale cache after a failed query. Final
// message acceptance uses this method to close the window between the earlier
// advisory policy check and queueing the message.
func (e *OspreyEnforcer) GetPolicyAuthoritative(ctx context.Context, did string) (*LabelPolicy, error) {
	if e == nil {
		return defaultPolicy(), nil
	}
	labels, _, err := e.activeLabelsFor(ctx, did, true)
	if err != nil {
		return defaultPolicy(), err
	}
	return e.policyWithEvidence(did, labels), nil
}

// GetPolicyForHealth reads current labels independently of submission
// lookups. A canceled health request cannot affect a send or its cache.
func (e *OspreyEnforcer) GetPolicyForHealth(ctx context.Context, did string) (*LabelPolicy, error) {
	if e == nil {
		return defaultPolicy(), nil
	}
	labels, details, _, _, err := e.queryActiveLabels(ctx, did)
	if err != nil {
		return nil, err
	}
	policy := policyFromLabels(labels)
	policy.LabelDetails = ownerSafeLabelDetails(labels, details)
	return policy, nil
}

// CheckSuspended is a backward-compatible shim for the pre-GetPolicy API.
// New callers should use GetPolicy directly.
func (e *OspreyEnforcer) CheckSuspended(ctx context.Context, did string) (bool, error) {
	p, err := e.GetPolicy(ctx, did)
	if err != nil {
		return false, err
	}
	return p.Suspended, nil
}

// activeLabelsFor returns the set of active labels for a DID. The bool
// indicates whether the result came from cache (true) or a fresh query (false).
// Cache/singleflight/fail-stale semantics are identical to the old
// CheckSuspended path — just over the full label set instead of one bool.
func (e *OspreyEnforcer) activeLabelsFor(ctx context.Context, did string, forceRefresh bool) (map[string]struct{}, bool, error) {
	e.mu.RLock()
	entry, ok := e.cache[did]
	e.mu.RUnlock()

	if !forceRefresh && ok && entry.complete && time.Since(entry.fetchedAt) < e.ttl && (entry.expiresAt.IsZero() || time.Now().Before(entry.expiresAt)) {
		return entry.activeLabels, true, nil
	}

	type sfResult struct {
		labels map[string]struct{}
		err    error
	}
	v, _, _ := e.flight.Do(did, func() (interface{}, error) {
		for attempt := 0; attempt < 2; attempt++ {
			e.mu.RLock()
			startEntry := e.cache[did]
			var startRevision uint64
			if startEntry != nil {
				startRevision = startEntry.revision
			}
			e.mu.RUnlock()

			labels, details, labelExpires, labelExpiresAt, err := e.queryActiveLabels(ctx, did)
			if err != nil {
				return sfResult{err: err}, nil
			}

			e.mu.Lock()
			current := e.cache[did]
			if current != nil && current.revision != startRevision {
				e.mu.Unlock()
				continue
			}
			mutationAsOf := make(map[string]PolicyMutationPosition)
			if current != nil {
				for label, position := range current.mutationAsOf {
					mutationAsOf[label] = position
				}
			}
			e.cache[did] = &ospreyEntry{
				details: details, expiresAt: labelExpiresAt, labelExpires: labelExpires,
				activeLabels:    labels,
				fetchedAt:       time.Now(),
				mutationAsOf:    mutationAsOf,
				complete:        true,
				projectionKnown: true,
				revision:        startRevision + 1,
			}
			e.mu.Unlock()
			return sfResult{labels: labels}, nil
		}
		return sfResult{err: errors.New("osprey policy changed during authoritative refresh")}, nil
	})
	result := v.(sfResult)
	if result.err == nil {
		// Close the small race between installing the query result and returning
		// it to the SMTP caller. A Kafka mutation landing in that window marks
		// the entry incomplete, so this submission fails closed and retries.
		e.mu.RLock()
		current := e.cache[did]
		if current != nil && current.complete {
			result.labels = current.activeLabels
		} else {
			result.err = errors.New("osprey policy changed after authoritative refresh")
		}
		e.mu.RUnlock()
	}

	if result.err != nil {
		log.Printf("osprey.enforce: did=%s unreachable error=%v", did, result.err)
		if forceRefresh {
			return nil, false, fmt.Errorf("osprey authoritative refresh: %w", result.err)
		}
		// Fail-stale: serve cached labels if the cache entry is complete and
		// within maxStaleAge of fetchedAt. Beyond that, a revoked
		// auto_suspended label could persist for arbitrary lengths of
		// time during an Osprey outage, and newly-applied auto_suspended
		// labels couldn't reach the relay. maxStaleAge = 0 disables the
		// cap (unlimited fail-stale).
		e.mu.RLock()
		entry, ok = e.cache[did]
		e.mu.RUnlock()
		// Drop only the labels whose own expiry has passed. An expired
		// restrictive label with no remaining hard block falls through to the
		// cold-cache decision; any other expiry (or a remaining block) still
		// serves the filtered stale entry.
		restrictiveExpired := false
		if ok && entry.complete {
			remaining, expired, hasBlock := staleRemainingLabels(entry, time.Now())
			restrictiveExpired = expired
			if (e.maxStaleAge == 0 || time.Since(entry.fetchedAt) < e.maxStaleAge) && (!expired || hasBlock) {
				log.Printf("osprey.enforce: did=%s serving stale cache (labels=%v age=%s)",
					did, labelNames(remaining), time.Since(entry.fetchedAt).Round(time.Second))
				return remaining, true, nil
			}
		}
		if restrictiveExpired {
			log.Printf("osprey.enforce: did=%s cached restriction reached expiry while unreachable; action=fall_through_to_cold_cache", did)
		} else if ok && entry.complete {
			// Cache entry exists but is too stale to serve. Log so an
			// operator graphing this can distinguish "no cache ever"
			// from "cache went past max-stale-age".
			log.Printf("osprey.enforce: did=%s cache too stale (age=%s max=%s) action=fall_through_to_cold_cache",
				did, time.Since(entry.fetchedAt).Round(time.Second), e.maxStaleAge)
		}
		// Cold cache (or stale-past-max) + Osprey unreachable. Default
		// behavior is fail-closed: without this branch, a relay restart
		// during an Osprey outage would let attackers send unsuspended
		// for the duration of the outage. Operators who need the
		// legacy fail-open semantics opt in via SetFailClosedOnColdCache.
		if e.failClosedOnColdCache {
			log.Printf("osprey.enforce: did=%s action=fail_closed reason=no_cache_and_unreachable", did)
			if e.coldCacheRecorder != nil {
				e.coldCacheRecorder.IncColdCacheDecision("denied")
			}
			return nil, false, ErrOspreyColdCache
		}
		log.Printf("osprey.enforce: did=%s action=fail_open reason=no_cache_and_unreachable", did)
		if e.coldCacheRecorder != nil {
			e.coldCacheRecorder.IncColdCacheDecision("allowed")
		}
		return nil, false, nil
	}

	return result.labels, false, nil
}

// ApplyPolicyMutation projects one Osprey event into the in-memory label set
// and returns the resulting composite policy. known is true only when the
// cache already contained an authoritative full label set; a mutation by
// itself cannot prove that some other blocking label is absent.
func (e *OspreyEnforcer) ApplyPolicyMutation(did, label string, active bool, position PolicyMutationPosition) (*LabelPolicy, bool, bool, error) {
	if e == nil {
		return defaultPolicy(), false, true, nil
	}
	e.snapshotMu.Lock()
	defer e.snapshotMu.Unlock()
	e.mu.Lock()
	entry, ok := e.cache[did]
	labels := make(map[string]struct{})
	known := ok && (entry.complete || entry.projectionKnown)
	if ok {
		for existing := range entry.activeLabels {
			labels[existing] = struct{}{}
		}
		if last, exists := entry.mutationAsOf[label]; exists {
			switch comparePolicyMutationPosition(position, last) {
			case -1:
				e.mu.Unlock()
				return policyFromLabels(labels), known, false, nil
			case 0:
				policy := policyFromLabels(labels)
				e.mu.Unlock()
				if err := e.snapshotLocked(); err != nil {
					return policy, known, true, err
				}
				return policy, known, true, nil
			}
		}
	}
	dirtyErr := e.markSnapshotDirtyLocked()
	if active {
		labels[label] = struct{}{}
	} else {
		delete(labels, label)
	}
	mutationAsOf := make(map[string]PolicyMutationPosition, 1)
	var fetchedAt time.Time
	var revision uint64 = 1
	if ok {
		mutationAsOf = make(map[string]PolicyMutationPosition, len(entry.mutationAsOf)+1)
		for existing, timestamp := range entry.mutationAsOf {
			mutationAsOf[existing] = timestamp
		}
		fetchedAt = entry.fetchedAt
		revision = entry.revision + 1
	}
	mutationAsOf[label] = position
	e.cache[did] = &ospreyEntry{
		activeLabels:    labels,
		fetchedAt:       fetchedAt,
		mutationAsOf:    mutationAsOf,
		complete:        false,
		projectionKnown: known,
		revision:        revision,
	}
	policy := policyFromLabels(labels)
	e.mu.Unlock()
	if dirtyErr != nil {
		return policy, known, true, dirtyErr
	}
	if err := e.snapshotLocked(); err != nil {
		return policy, known, true, err
	}
	return policy, known, true, nil
}

// ShadowLabelPrefix marks a label as an observation-only variant of an
// otherwise enforcing label. Rule authors who want to land a new
// high-impact rule safely emit "shadow:<label>" for a bake-in period;
// policyFromLabels ignores anything with this prefix, so the label
// shows up in admin surfaces and events without changing send
// behavior. Promote to the real label name once the observed verdicts
// look right.
const ShadowLabelPrefix = "shadow:"

// IsShadowLabel reports whether a label value is an observation-only
// shadow variant. Callers filter on this when they want to split
// labels by "affects policy" vs "observation only" buckets.
func IsShadowLabel(label string) bool {
	return strings.HasPrefix(label, ShadowLabelPrefix)
}

// policyFromLabels is the single source of truth for label-to-policy
// mapping. Kept separate from the cache/transport code so it is
// trivially unit-testable without network.
//
// Labels with the ShadowLabelPrefix are ignored for policy. They are
// still cached by the enforcer (queryActiveLabels is oblivious to the
// prefix) and visible in /admin/shadow-verdicts, so ops can evaluate
// a rule's observed impact before promoting it to enforce.
func policyFromLabels(labels map[string]struct{}) *LabelPolicy {
	p := defaultPolicy()
	if labels == nil {
		return p
	}
	if _, ok := labels["auto_suspended"]; ok {
		p.Suspended = true
		p.SuspendReason = "auto_suspended by T&S rules"
	}
	if _, ok := labels["domain_spray_suspended"]; ok {
		p.DomainSpraySuspended = true
		if p.SuspendReason == "" {
			p.SuspendReason = "recipient-domain-spray safety rule"
		}
	}
	if _, ok := labels["content_spray_extreme"]; ok {
		p.ContentSpraySuspended = true
		if p.SuspendReason == "" {
			p.SuspendReason = "same-content-spray safety rule"
		}
	}
	if _, ok := labels["complaint_received"]; ok {
		p.ComplaintReceived = true
	}
	if _, ok := labels["highly_trusted"]; ok {
		p.SkipWarming = true
	}
	// Warming burst detected → throttle. burst_warming can co-exist with
	// warming_period (the new sender is exceeding the curve); we honor the
	// throttle but let the warming check still apply.
	if _, ok := labels["burst_warming"]; ok {
		p.HourlyLimitMultiplier *= 0.5
	}
	// burst_established is observational only — no policy effect yet.
	return p
}

// labelNames returns a sorted slice of label names for log messages. Kept
// separate so the hot path doesn't allocate for logging when the cache is
// warm and the labels are unused.
func labelNames(labels map[string]struct{}) []string {
	if labels == nil {
		return nil
	}
	out := make([]string, 0, len(labels))
	for k := range labels {
		out = append(out, k)
	}
	return out
}

// CleanExpired removes cache values older than 2× TTL while retaining an
// incomplete generation tombstone. The tombstone is load-bearing: a query may
// have captured the old revision immediately before cleanup, and a Kafka
// mutation may land immediately after it. Resetting or deleting the revision
// would let that in-flight query overwrite the newer mutation.
// Wire into the hourly cleanup goroutine.
func (e *OspreyEnforcer) CleanExpired() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	maxAge := 2 * e.ttl
	removed := 0
	for did, entry := range e.cache {
		if entry == nil || entry.fetchedAt.IsZero() || time.Since(entry.fetchedAt) < maxAge {
			continue
		}
		mutations := make(map[string]PolicyMutationPosition, len(entry.mutationAsOf))
		for label, position := range entry.mutationAsOf {
			mutations[label] = position
		}
		e.cache[did] = &ospreyEntry{
			activeLabels:    map[string]struct{}{},
			mutationAsOf:    mutations,
			complete:        false,
			projectionKnown: false,
			revision:        entry.revision,
		}
		removed++
	}
	return removed
}

// Reachable returns true if Osprey responded to a check within the last TTL,
// OR if no checks have been attempted yet (empty cache). The empty-cache case
// is intentional: at startup we have no evidence that Osprey is down, so the
// health gauge shouldn't flip red on idle periods or immediately after boot.
func (e *OspreyEnforcer) Reachable() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, entry := range e.cache {
		if time.Since(entry.fetchedAt) < e.ttl {
			return true
		}
	}
	return len(e.cache) == 0 // no checks yet = not unreachable
}

// queryActiveLabels fetches the full set of active (status=1) labels for a DID.
// Returns an empty map (not nil) when the DID has no labels so downstream
// cache consumers can distinguish "checked, none set" from "not checked yet".
func (e *OspreyEnforcer) queryActiveLabels(ctx context.Context, did string) (map[string]struct{}, map[string]OspreyLabelDetail, map[string]time.Time, time.Time, error) {
	states, err := e.queryLabelStates(ctx, did)
	if err != nil {
		return nil, nil, nil, time.Time{}, err
	}
	labels, details, labelExpires, expiresAt := activeLabelDetails(states, time.Now())
	return labels, details, labelExpires, expiresAt, nil
}

func (e *OspreyEnforcer) queryLabelStates(ctx context.Context, did string) (map[string]ospreyLabelState, error) {
	u := e.apiURL + "/entities/labels?" + url.Values{
		"entity_type": {"SenderDID"},
		"entity_id":   {did},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osprey returned status %d", resp.StatusCode)
	}

	var result ospreyLabelsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&result); err != nil {
		// Malformed response — return error so GetPolicy falls through to
		// the fail-stale path (preserving any cached labels) instead of
		// overwriting a known-label-bearing entry with an empty set.
		return nil, fmt.Errorf("malformed osprey response: %w", err)
	}

	return result.Labels, nil
}
