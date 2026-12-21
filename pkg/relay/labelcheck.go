// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// LabelChecker verifies that a DID has the required labels via the labeler's XRPC API.
// It implements fail-closed behavior: if the labeler is unreachable and the cache has
// expired, the check returns an error (which the caller should treat as a rejection).
//
// Graduated cache TTL:
//   - New members (< 100 sends): 5 minutes
//   - Established members (100+ sends): 1 hour
type LabelChecker struct {
	// labelerURL is the data-plane URL — used for /xrpc/* queries
	// (queryLabels, queryLabelsForActor). Typically a public HTTPS
	// endpoint reachable from anywhere.
	labelerURL string

	// labelerAdminURL is the control-plane URL — used for /admin/*
	// RPCs (currently /admin/reverify and /admin/revoke). Public
	// labeler hosts intentionally return 404 for /admin/* as a
	// security backstop, so this MUST be an internal URL reachable
	// from the relay (e.g. over the private network). Falls back to
	// labelerURL when empty so existing deployments don't break
	// silently — but admin RPCs will 404 in that case.
	labelerAdminURL string
	client          *http.Client

	mu    sync.RWMutex
	cache map[string]*labelCacheEntry

	// Configurable TTLs (overridable for testing)
	newMemberTTL         time.Duration
	establishedMemberTTL time.Duration

	// adminToken authenticates calls to the labeler's /admin/* admin
	// endpoints. The labeler's admin handler accepts the token in a
	// Bearer header and returns 401 without it. Empty disables
	// ForceReverify and RevokeMember, which return errors in that
	// case rather than silently issuing unauthenticated requests.
	adminToken string

	// adminCalls tracks the outcome of /admin/* RPCs. Optional —
	// nil means the metric is not wired (tests / standalone use).
	// In production it's the operator-visible signal that revoke
	// or reverify is silently failing; both paths are best-effort
	// and don't return errors to the caller, so without this any
	// breakage stays invisible.
	adminCalls *prometheus.CounterVec
}

type labelCacheEntry struct {
	verified  bool
	fetchedAt time.Time
}

// ErrLabelerUnavailable means this Relay has no configured labeler.
var ErrLabelerUnavailable = errors.New("labeler is unavailable")

// NewLabelChecker creates a label checker that queries the given labeler URL.
func NewLabelChecker(labelerURL string, client *http.Client) *LabelChecker {
	return &LabelChecker{
		labelerURL:           labelerURL,
		client:               client,
		cache:                make(map[string]*labelCacheEntry),
		newMemberTTL:         5 * time.Minute,
		establishedMemberTTL: 1 * time.Hour,
	}
}

// SetAdminURL plumbs the control-plane URL used for /admin/* RPCs.
// When empty, admin RPCs fall back to labelerURL — appropriate only
// when the labeler is reachable directly (no public Caddy with an
// /admin/* 404 backstop in front of it). In production split-deploy,
// always set this to an internal hostname.
func (lc *LabelChecker) SetAdminURL(adminURL string) {
	lc.labelerAdminURL = adminURL
}

// SetAdminCallsMetric wires the counter that tracks /admin/* RPC
// outcomes. Optional — nil leaves the metric paths inert. In
// production this is the operator-visible signal that revoke /
// reverify is failing; without it, those best-effort paths silently
// drop errors.
func (lc *LabelChecker) SetAdminCallsMetric(c *prometheus.CounterVec) {
	lc.adminCalls = c
}

// recordAdminCall increments the admin-calls counter when wired.
// Centralized so the call sites stay one line each.
func (lc *LabelChecker) recordAdminCall(operation, status string) {
	if lc.adminCalls != nil {
		lc.adminCalls.WithLabelValues(operation, status).Inc()
	}
}

// ProbeAdminReachable sends an unauthenticated GET to the configured admin
// /admin/revoke route. The labeler returns 405 for GET. A 404 indicates the
// URL may point to the public proxy, which blocks the admin path.
//
// Other statuses and transport failures do not establish bad routing.
// Without an admin token the probe does nothing.
func (lc *LabelChecker) ProbeAdminReachable(ctx context.Context) error {
	if lc.labelerURL == "" || lc.adminToken == "" {
		return nil
	}
	u := lc.adminBase() + "/admin/revoke"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil // construction errors aren't config-misuse signals
	}
	resp, err := lc.client.Do(req)
	if err != nil {
		// Network failure is not a config bug — labeler may simply
		// be down. The caller decides whether to warn or proceed.
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("labeler admin probe got 404 from %s — the URL is likely fronted by a public proxy that 404s /admin/*. Point labelerAdminURL at the internal labeler hostname instead", u)
	}
	return nil
}

// adminBase returns the URL used for /admin/* calls — preferring the
// dedicated admin URL when set, falling back to labelerURL otherwise.
func (lc *LabelChecker) adminBase() string {
	if lc.labelerAdminURL != "" {
		return lc.labelerAdminURL
	}
	return lc.labelerURL
}

// SetAdminToken plumbs the bearer credential used for the labeler's
// /admin/* endpoints (currently /admin/reverify). Empty disables
// ForceReverify, which returns an error in that case rather than
// silently issuing an unauthenticated request.
func (lc *LabelChecker) SetAdminToken(token string) {
	lc.adminToken = token
}

// ForceReverify asks the labeler to immediately re-evaluate every
// attestation owned by the given DID — same code path the periodic
// reverify scheduler runs, just scoped to one DID and triggered on
// demand. Used by the relay's Force re-label button
// when a member fixes a DNS record and wants their labels to land
// without waiting the rest of the reverify interval.
//
// Returns nil when the labeler accepted the request (HTTP 200, regardless
// of whether labels actually changed — the labeler's response body is
// advisory). Returns an error on transport failure, 4xx/5xx response,
// or when no admin token is configured.
func (lc *LabelChecker) ForceReverify(ctx context.Context, did string) error {
	if lc.labelerURL == "" {
		return ErrLabelerUnavailable
	}
	if lc.adminToken == "" {
		lc.recordAdminCall("reverify", "error")
		return fmt.Errorf("force reverify: no admin token configured")
	}
	u := lc.adminBase() + "/admin/reverify?" + url.Values{"did": {did}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		lc.recordAdminCall("reverify", "error")
		return err
	}
	req.Header.Set("Authorization", "Bearer "+lc.adminToken)

	resp, err := lc.client.Do(req)
	if err != nil {
		lc.recordAdminCall("reverify", "error")
		return fmt.Errorf("force reverify: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		lc.recordAdminCall("reverify", "error")
		return fmt.Errorf("force reverify: labeler returned status %d", resp.StatusCode)
	}
	// Response body is advisory (per-domain processed/error list); we
	// drain it for connection reuse but don't decode here. The relay
	// handler that calls this just wants to know "did the labeler
	// accept the request", and tells the user to refresh.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	lc.recordAdminCall("reverify", "ok")
	return nil
}

// RevokeMember asks the labeler to permanently revoke every active
// label for the DID and to drop all attestation rows it has for that
// DID — used by the admin "delete member" path so a deleted account's
// labels don't keep getting re-issued by the reverify scheduler
//
// reason is logged on the labeler side; pass a short tag like
// "admin_delete" or "ui_delete" so audit logs can trace why the
// revoke fired.
//
// Returns nil on HTTP 200. Returns an error on transport failure,
// non-200 response, or when no admin token is configured. Callers
// should NOT abort their primary action (DB delete) on a revoke
// failure — log it and surface for manual retry, but the local
// authoritative state (member is gone) has priority.
func (lc *LabelChecker) RevokeMember(ctx context.Context, did, reason string) error {
	if lc.labelerURL == "" {
		return ErrLabelerUnavailable
	}
	if lc.adminToken == "" {
		lc.recordAdminCall("revoke", "error")
		return fmt.Errorf("revoke member: no admin token configured")
	}
	q := url.Values{"did": {did}}
	if reason != "" {
		q.Set("reason", reason)
	}
	u := lc.adminBase() + "/admin/revoke?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		lc.recordAdminCall("revoke", "error")
		return err
	}
	req.Header.Set("Authorization", "Bearer "+lc.adminToken)

	resp, err := lc.client.Do(req)
	if err != nil {
		lc.recordAdminCall("revoke", "error")
		return fmt.Errorf("revoke member: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		lc.recordAdminCall("revoke", "error")
		return fmt.Errorf("revoke member: labeler returned status %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	lc.recordAdminCall("revoke", "ok")
	return nil
}

// UnrevokeMember asks the labeler to clear the revoked-DID tombstone
// for the DID so the next attestation upsert succeeds -- used by the
// relay's authenticated re-enrollment path when a previously-revoked
// member re-enrolls.
//
// reason is logged on the labeler side; pass a short tag like
// "reenroll" so audit logs can trace why the unrevoke fired.
//
// Returns nil on HTTP 200. Returns an error on transport failure,
// non-200 response, or when no admin token is configured. The endpoint
// is idempotent -- clearing a non-revoked DID is a no-op 2xx -- so the
// worker can retry safely.
func (lc *LabelChecker) UnrevokeMember(ctx context.Context, did, reason string) error {
	if lc.labelerURL == "" {
		return ErrLabelerUnavailable
	}
	if lc.adminToken == "" {
		lc.recordAdminCall("unrevoke", "error")
		return fmt.Errorf("unrevoke member: no admin token configured")
	}
	q := url.Values{"did": {did}}
	if reason != "" {
		q.Set("reason", reason)
	}
	u := lc.adminBase() + "/admin/unrevoke?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		lc.recordAdminCall("unrevoke", "error")
		return err
	}
	req.Header.Set("Authorization", "Bearer "+lc.adminToken)

	resp, err := lc.client.Do(req)
	if err != nil {
		lc.recordAdminCall("unrevoke", "error")
		return fmt.Errorf("unrevoke member: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		lc.recordAdminCall("unrevoke", "error")
		return fmt.Errorf("unrevoke member: labeler returned status %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	lc.recordAdminCall("unrevoke", "ok")
	return nil
}

// RequiredLabels are the labels a member must have to use the relay.
var RequiredLabels = []string{"verified-mail-operator", "relay-member"}

// ErrRequiredLabelsMissing identifies a completed label lookup that denied sending.
var ErrRequiredLabelsMissing = errors.New("domain verification is incomplete; check the domain's DNS status and contact support if verification should already be complete")

// CheckLabels verifies that the DID has all required labels. sendCount is used
// to determine the cache TTL (graduated). Returns (true, nil) if verified,
// (false, nil) if labels are missing, or (false, error) if the labeler is unreachable
// and the cache has expired (fail-closed).
func (lc *LabelChecker) CheckLabels(ctx context.Context, did string, sendCount int64) (bool, error) {
	verified, _, err := lc.CheckLabelsWithCache(ctx, did, sendCount)
	return verified, err
}

// CheckLabelsWithCache also reports whether the decision came from cache.
func (lc *LabelChecker) CheckLabelsWithCache(ctx context.Context, did string, sendCount int64) (verified, cached bool, err error) {
	ttl := lc.newMemberTTL
	if sendCount >= 100 {
		ttl = lc.establishedMemberTTL
	}

	// Check cache
	lc.mu.RLock()
	entry, ok := lc.cache[did]
	lc.mu.RUnlock()

	if ok && time.Since(entry.fetchedAt) < ttl {
		return entry.verified, true, nil
	}

	// Cache miss or expired — query labeler
	verified, err = lc.queryLabeler(ctx, did)
	if err != nil {
		// Fail-closed: if labeler is unreachable and cache is expired, return error
		return false, false, fmt.Errorf("label check failed (fail-closed): %w", err)
	}

	// Update cache
	lc.mu.Lock()
	lc.cache[did] = &labelCacheEntry{
		verified:  verified,
		fetchedAt: time.Now(),
	}
	lc.mu.Unlock()

	return verified, false, nil
}

// Reachable returns true if the labeler responded to the last check for any DID.
// Used for the Prometheus reachability metric.
func (lc *LabelChecker) Reachable() bool {
	if lc.labelerURL == "" {
		return false
	}
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	// If we have any recent cache entry, the labeler was reachable
	for _, entry := range lc.cache {
		if time.Since(entry.fetchedAt) < 5*time.Minute {
			return true
		}
	}
	return len(lc.cache) == 0 // no checks yet = not unreachable
}

type queryLabelsResponse struct {
	Cursor string       `json:"cursor"`
	Labels []queryLabel `json:"labels"`
}

type queryLabel struct {
	Val string `json:"val"`
	Neg bool   `json:"neg"`
}

// CleanExpired removes expired entries from the label cache.
// Returns the number of entries removed. Safe for concurrent use.
func (lc *LabelChecker) CleanExpired() int {
	lc.mu.Lock()
	defer lc.mu.Unlock()

	removed := 0
	for did, entry := range lc.cache {
		// Use the longer TTL (established) as the max lifetime.
		// Expired under both TTLs means it's definitely stale.
		if time.Since(entry.fetchedAt) >= lc.establishedMemberTTL {
			delete(lc.cache, did)
			removed++
		}
	}
	return removed
}

const queryLabelsPageLimit = 250

// QueryLabels returns the effective active label values for a DID. It follows
// the labeler's historical-record pagination and applies latest-record-wins
// semantics before returning values.
// A configured labeler that is unreachable or returns no labels yields nil.
// A disabled labeler returns an error.
func (lc *LabelChecker) QueryLabels(ctx context.Context, did string) ([]string, error) {
	labels, err := lc.queryAllLabels(ctx, did)
	if err != nil {
		if errors.Is(err, ErrLabelerUnavailable) {
			return nil, err
		}
		return nil, nil // best-effort callers preserve their existing fallback
	}
	return activeLabelValues(effectiveLabelStates(labels)), nil
}

// QueryEffectiveActiveLabels returns the effective (latest-record-wins,
// non-negated) label values for a DID, propagating failures as errors.
//
// This is the strict sibling of QueryLabels for callers that must
// distinguish "the DID has no labels" from "the labeler could not be
// asked". The attestation-drift reconciler depends on
// that distinction: an unreachable labeler returning (nil, nil) would
// read as "attestation missing" and fire a false drift alert for every
// active member. It also applies the same effective-state reduce as
// QueryLabelsWithStatus, so an issued-then-revoked label does not
// report as active.
func (lc *LabelChecker) QueryEffectiveActiveLabels(ctx context.Context, did string) ([]string, error) {
	labels, err := lc.queryAllLabels(ctx, did)
	if err != nil {
		return nil, err
	}
	return activeLabelValues(effectiveLabelStates(labels)), nil
}

// LabelWithStatus pairs a label value with its effective negation state.
type LabelWithStatus struct {
	Val string
	Neg bool
}

// QueryLabelsWithStatus returns the effective state of every label ever issued
// for the DID. The labeler API returns all historical records; this method
// reduces them to one entry per label value where the latest record wins.
func (lc *LabelChecker) QueryLabelsWithStatus(ctx context.Context, did string) ([]LabelWithStatus, error) {
	labels, err := lc.queryAllLabels(ctx, did)
	if err != nil {
		return nil, err
	}
	return effectiveLabelStates(labels), nil
}

// queryAllLabels reads the complete ordered label history for a DID. The
// labeler caps queryLabels pages at 250 records and returns oldest records
// first, so reducing a single page can report stale state after enough churn.
// The request context bounds the total work. Cursor cycle detection prevents a
// malformed server response from turning one account request into a loop.
func (lc *LabelChecker) queryAllLabels(ctx context.Context, did string) ([]queryLabel, error) {
	if lc.labelerURL == "" {
		return nil, ErrLabelerUnavailable
	}
	var all []queryLabel
	cursor := ""
	seenCursors := make(map[string]struct{})

	for {
		q := url.Values{
			"uriPatterns": {did},
			"limit":       {strconv.Itoa(queryLabelsPageLimit)},
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		u := lc.labelerURL + "/xrpc/com.atproto.label.queryLabels?" + q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := lc.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("labeler request: %w", err)
		}

		var result queryLabelsResponse
		decodeErr := func() error {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
				return fmt.Errorf("labeler returned status %d", resp.StatusCode)
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
				return fmt.Errorf("decode labeler response: %w", err)
			}
			return nil
		}()
		if decodeErr != nil {
			return nil, decodeErr
		}

		all = append(all, result.Labels...)
		if len(result.Labels) < queryLabelsPageLimit || result.Cursor == "" {
			return all, nil
		}
		if _, seen := seenCursors[result.Cursor]; seen {
			return nil, fmt.Errorf("labeler returned non-advancing cursor %q", result.Cursor)
		}
		seenCursors[result.Cursor] = struct{}{}
		cursor = result.Cursor
	}
}

// effectiveLabelStates reduces oldest-to-newest history to one deterministic
// entry per value. The output follows the order of each value's final event.
func effectiveLabelStates(labels []queryLabel) []LabelWithStatus {
	seen := make(map[string]struct{}, len(labels))
	reversed := make([]LabelWithStatus, 0, len(labels))
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		if _, ok := seen[label.Val]; ok {
			continue
		}
		seen[label.Val] = struct{}{}
		reversed = append(reversed, LabelWithStatus(label))
	}
	slices.Reverse(reversed)
	return reversed
}

func activeLabelValues(labels []LabelWithStatus) []string {
	active := make([]string, 0, len(labels))
	for _, label := range labels {
		if !label.Neg {
			active = append(active, label.Val)
		}
	}
	return active
}

// DomainVerificationState is the per-domain reconciliation lifecycle the
// labeler exposes via email.atmos.getVerificationStatus. The
// relay's account page reads it to explain why a domain isn't verified yet.
type DomainVerificationState struct {
	Domain       string
	Status       string // "pending" | "verified" | "failed"
	FailureKind  string // "" | "transient" | "action_required"
	Reason       string // human-readable failure detail (last_error)
	AttemptCount int
	NextCheckAt  string // RFC3339; empty == due now
}

// verificationStatusResponse mirrors internal/server.verificationStatusResponse
// — only the fields the relay consumes are declared.
type verificationStatusResponse struct {
	Attestations []struct {
		Domain       string `json:"domain"`
		Status       string `json:"status"`
		FailureKind  string `json:"failureKind"`
		Reason       string `json:"reason"`
		AttemptCount int    `json:"attemptCount"`
		NextCheckAt  string `json:"nextCheckAt"`
	} `json:"attestations"`
}

// QueryVerificationState fetches every domain's reconciliation lifecycle state
// for a DID from the labeler and returns it keyed by domain. Best-effort,
// mirroring QueryLabels: a labeler that is unreachable, returns non-200, or
// sends an undecodable body yields (nil, nil) so the account page degrades to
// the live-DNS verdict rather than 500ing. Disabled labelers and invalid
// request URLs return an error.
func (lc *LabelChecker) QueryVerificationState(ctx context.Context, did string) (map[string]DomainVerificationState, error) {
	if lc.labelerURL == "" {
		return nil, ErrLabelerUnavailable
	}
	u := lc.labelerURL + "/xrpc/email.atmos.getVerificationStatus?" + url.Values{
		"did": {did},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	resp, err := lc.client.Do(req)
	if err != nil {
		return nil, nil // labeler unreachable — don't fail the UI
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}

	var result verificationStatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return nil, nil
	}

	out := make(map[string]DomainVerificationState, len(result.Attestations))
	for _, a := range result.Attestations {
		out[a.Domain] = DomainVerificationState{
			Domain:       a.Domain,
			Status:       a.Status,
			FailureKind:  a.FailureKind,
			Reason:       a.Reason,
			AttemptCount: a.AttemptCount,
			NextCheckAt:  a.NextCheckAt,
		}
	}
	return out, nil
}

func (lc *LabelChecker) queryLabeler(ctx context.Context, did string) (bool, error) {
	labels, err := lc.queryAllLabels(ctx, did)
	if err != nil {
		return false, err
	}

	activeLabels := make(map[string]bool)
	for _, label := range effectiveLabelStates(labels) {
		if !label.Neg {
			activeLabels[label.Val] = true
		}
	}

	for _, required := range RequiredLabels {
		if !activeLabels[required] {
			return false, nil
		}
	}

	return true, nil
}
