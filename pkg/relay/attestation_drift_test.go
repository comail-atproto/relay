// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Tests for the attestation-drift reconciler (chainlink #431 / gitea
// #1411): the periodic detection job that sweeps active member_domains
// and flags any whose DID has no effective verified-mail-operator label
// from the labeler — the drifter.example / self.surf drift class, where a
// member lands status=active with no labeler attestation row. Detection
// only: the reconciler must never write attestations or labels.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// --- fakes ---

// fakeDriftStore returns a canned member list (or error) for
// ListMembersWithDomains.
type fakeDriftStore struct {
	members []relaystore.MemberWithDomainSummary
	err     error
}

func (f *fakeDriftStore) ListMembersWithDomains(ctx context.Context) ([]relaystore.MemberWithDomainSummary, error) {
	return f.members, f.err
}

// fakeDriftLabeler is the mock labeler: per-DID label sets, per-DID
// errors, and a call log so tests can assert query count + targets.
type fakeDriftLabeler struct {
	mu      sync.Mutex
	labels  map[string][]string // did → active label vals
	errs    map[string]error    // did → forced error
	queried []string            // DIDs queried, in order
}

func (f *fakeDriftLabeler) QueryEffectiveActiveLabels(ctx context.Context, did string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queried = append(f.queried, did)
	if err, ok := f.errs[did]; ok {
		return nil, err
	}
	return f.labels[did], nil
}

func (f *fakeDriftLabeler) queriedDIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.queried))
	copy(out, f.queried)
	return out
}

// fakeDriftMetrics records every Set/Clear so tests can assert the
// exact published gauge state per domain.
type fakeDriftMetrics struct {
	mu      sync.Mutex
	set     map[string]bool // domain → drifting (last Set wins)
	cleared []string
}

func newFakeDriftMetrics() *fakeDriftMetrics {
	return &fakeDriftMetrics{set: make(map[string]bool)}
}

func (f *fakeDriftMetrics) SetAttestationDrift(domain string, drifting bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set[domain] = drifting
}

func (f *fakeDriftMetrics) ClearAttestationDrift(domain string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.set, domain)
	f.cleared = append(f.cleared, domain)
}

func (f *fakeDriftMetrics) state(domain string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.set[domain]
	return v, ok
}

func activeMember(did string, domains ...string) relaystore.MemberWithDomainSummary {
	m := relaystore.MemberWithDomainSummary{Domains: domains}
	m.DID = did
	m.Status = relaystore.StatusActive
	return m
}

func newTestDriftReconciler(store *fakeDriftStore, labeler *fakeDriftLabeler, metrics *fakeDriftMetrics) *AttestationDriftReconciler {
	return NewAttestationDriftReconciler(AttestationDriftConfig{
		Store:   store,
		Labels:  labeler,
		Metrics: metrics,
	})
}

// --- sweep behavior ---

// A labeled active member is healthy: gauge published as 0 for each of
// its domains, no drift counted.
func TestAttestationDrift_LabeledMemberIsHealthy(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:good", "good.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{
		"did:plc:good": {"verified-mail-operator", "relay-member"},
	}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 0 {
		t.Errorf("Drifted = %d, want 0", stats.Drifted)
	}
	if stats.Checked != 1 {
		t.Errorf("Checked = %d, want 1", stats.Checked)
	}
	if drifting, ok := metrics.state("good.example"); !ok || drifting {
		t.Errorf("gauge for good.example = (%v, %v), want (false, published)", drifting, ok)
	}
}

// The core drift case (drifter.example / self.surf): member is active but
// the labeler has no verified-mail-operator label for the DID. Every
// domain of the DID drifts.
func TestAttestationDrift_UnlabeledActiveMemberDrifts(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:drifter", "drifter.example", "self.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{
		"did:plc:drifter": nil, // labeler reachable, zero labels
	}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 2 {
		t.Errorf("Drifted = %d, want 2", stats.Drifted)
	}
	for _, d := range []string{"drifter.example", "self.example"} {
		if drifting, ok := metrics.state(d); !ok || !drifting {
			t.Errorf("gauge for %s = (%v, %v), want (true, published)", d, drifting, ok)
		}
	}
}

// relay-member alone is NOT enough — the attestation gap is about the
// verified-mail-operator label specifically.
func TestAttestationDrift_RelayMemberLabelAloneStillDrifts(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:partial", "partial.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{
		"did:plc:partial": {"relay-member"},
	}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 1 {
		t.Errorf("Drifted = %d, want 1", stats.Drifted)
	}
	if drifting, ok := metrics.state("partial.example"); !ok || !drifting {
		t.Errorf("gauge for partial.example = (%v, %v), want (true, published)", drifting, ok)
	}
}

// Non-active members (pending, suspended, no_domain) are out of scope:
// no labeler query is issued for them at all.
func TestAttestationDrift_NonActiveMembersSkipped(t *testing.T) {
	pending := activeMember("did:plc:pending", "pending.example")
	pending.Status = relaystore.StatusPending
	suspended := activeMember("did:plc:suspended", "suspended.example")
	suspended.Status = relaystore.StatusSuspended

	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{pending, suspended}}
	labeler := &fakeDriftLabeler{}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if got := labeler.queriedDIDs(); len(got) != 0 {
		t.Errorf("labeler queried for %v, want no queries", got)
	}
	if stats.Checked != 0 || stats.Drifted != 0 {
		t.Errorf("stats = %+v, want zero checked/drifted", stats)
	}
}

// A member with no domains has nothing to drift; don't waste a labeler
// round-trip on it.
func TestAttestationDrift_ActiveMemberWithoutDomainsSkipped(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:nodomains"),
	}}
	labeler := &fakeDriftLabeler{}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	r.SweepOnce(context.Background())

	if got := labeler.queriedDIDs(); len(got) != 0 {
		t.Errorf("labeler queried for %v, want no queries", got)
	}
}

// One labeler query per DID, even when the DID owns several domains.
func TestAttestationDrift_OneQueryPerDID(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:multi", "a.example", "b.example", "c.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{
		"did:plc:multi": {"verified-mail-operator"},
	}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if got := labeler.queriedDIDs(); len(got) != 1 || got[0] != "did:plc:multi" {
		t.Errorf("labeler queries = %v, want exactly one for did:plc:multi", got)
	}
	if stats.Checked != 3 {
		t.Errorf("Checked = %d, want 3 (one per domain)", stats.Checked)
	}
}

// Labeler unreachable for a DID must NOT count as drift — "can't tell"
// is different from "attestation missing". The member is skipped and
// any previously-published gauge state for its domains stays untouched.
func TestAttestationDrift_LabelerErrorIsNotDrift(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:flaky", "flaky.example"),
	}}
	labeler := &fakeDriftLabeler{errs: map[string]error{
		"did:plc:flaky": errors.New("labeler request: connection refused"),
	}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 0 {
		t.Errorf("Drifted = %d, want 0 (unreachable labeler must not alert)", stats.Drifted)
	}
	if stats.SkippedMembers != 1 {
		t.Errorf("SkippedMembers = %d, want 1", stats.SkippedMembers)
	}
	if _, ok := metrics.state("flaky.example"); ok {
		t.Errorf("gauge for flaky.example was published on a labeler error; want untouched")
	}
	if len(metrics.cleared) != 0 {
		t.Errorf("cleared = %v, want none (error must not clear prior state)", metrics.cleared)
	}
}

// One bad DID must not halt the sweep: the next member still gets
// evaluated and can drift.
func TestAttestationDrift_ErrorOnOneDIDDoesNotHaltSweep(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:flaky", "flaky.example"),
		activeMember("did:plc:drifter", "drifter.example"),
	}}
	labeler := &fakeDriftLabeler{
		labels: map[string][]string{"did:plc:drifter": nil},
		errs:   map[string]error{"did:plc:flaky": errors.New("boom")},
	}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 1 {
		t.Errorf("Drifted = %d, want 1 (drifter still evaluated after flaky)", stats.Drifted)
	}
	if drifting, ok := metrics.state("drifter.example"); !ok || !drifting {
		t.Errorf("gauge for drifter.example = (%v, %v), want (true, published)", drifting, ok)
	}
}

// Store error: log-and-return, nothing published, no panic.
func TestAttestationDrift_StoreErrorIsSafe(t *testing.T) {
	store := &fakeDriftStore{err: errors.New("db is sad")}
	labeler := &fakeDriftLabeler{}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	stats := r.SweepOnce(context.Background())

	if stats.Checked != 0 || stats.Drifted != 0 {
		t.Errorf("stats = %+v, want all-zero on store error", stats)
	}
	if len(metrics.set) != 0 {
		t.Errorf("metrics published %v on store error, want none", metrics.set)
	}
}

// Drift that resolves (label lands, or domain removed) must not leave a
// stale drifting series behind: a later sweep that no longer covers the
// domain clears its gauge.
func TestAttestationDrift_StaleDomainSeriesCleared(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:drifter", "gone.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{"did:plc:drifter": nil}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	r.SweepOnce(context.Background())
	if drifting, ok := metrics.state("gone.example"); !ok || !drifting {
		t.Fatalf("setup: gone.example should drift on first sweep, got (%v, %v)", drifting, ok)
	}

	// Domain removed from the roster (deleted, or member suspended).
	store.members = nil
	r.SweepOnce(context.Background())

	if _, ok := metrics.state("gone.example"); ok {
		t.Errorf("gauge for gone.example still published after domain left the roster")
	}
	want := []string{"gone.example"}
	sort.Strings(metrics.cleared)
	if len(metrics.cleared) != 1 || metrics.cleared[0] != want[0] {
		t.Errorf("cleared = %v, want %v", metrics.cleared, want)
	}
}

// When a member is skipped on a labeler error, its domains do NOT get
// cleared as stale — the prior verdict survives the outage.
func TestAttestationDrift_SkippedMemberDomainsNotClearedAsStale(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:drifter", "drifter.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{"did:plc:drifter": nil}}
	metrics := newFakeDriftMetrics()

	r := newTestDriftReconciler(store, labeler, metrics)
	r.SweepOnce(context.Background())
	if drifting, ok := metrics.state("drifter.example"); !ok || !drifting {
		t.Fatalf("setup: drifter.example should drift on first sweep, got (%v, %v)", drifting, ok)
	}

	// Labeler goes down for the second sweep.
	labeler.errs = map[string]error{"did:plc:drifter": errors.New("down")}
	r.SweepOnce(context.Background())

	if drifting, ok := metrics.state("drifter.example"); !ok || !drifting {
		t.Errorf("gauge for drifter.example = (%v, %v) after labeler outage, want drift verdict preserved", drifting, ok)
	}
	if len(metrics.cleared) != 0 {
		t.Errorf("cleared = %v, want none", metrics.cleared)
	}
}

// --- config defaults + clamping ---

// Interval is configurable within the spec's 15min–daily band; zero
// gets the 1h default, out-of-band values are clamped.
func TestAttestationDrift_IntervalDefaultsAndClamp(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"zero gets default", 0, DefaultAttestationDriftInterval},
		{"negative gets default", -time.Hour, DefaultAttestationDriftInterval},
		{"below band clamps up", time.Minute, MinAttestationDriftInterval},
		{"above band clamps down", 48 * time.Hour, MaxAttestationDriftInterval},
		{"in band passes through", 4 * time.Hour, 4 * time.Hour},
		{"band floor allowed", 15 * time.Minute, 15 * time.Minute},
		{"band ceiling allowed", 24 * time.Hour, 24 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewAttestationDriftReconciler(AttestationDriftConfig{
				Store:    &fakeDriftStore{},
				Labels:   &fakeDriftLabeler{},
				Interval: tc.in,
			})
			if got := r.Interval(); got != tc.want {
				t.Errorf("Interval() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Nil metrics must not panic — the reconciler still sweeps and logs.
func TestAttestationDrift_NilMetricsSafe(t *testing.T) {
	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:drifter", "drifter.example"),
	}}
	labeler := &fakeDriftLabeler{labels: map[string][]string{"did:plc:drifter": nil}}

	r := NewAttestationDriftReconciler(AttestationDriftConfig{Store: store, Labels: labeler})
	stats := r.SweepOnce(context.Background())
	if stats.Drifted != 1 {
		t.Errorf("Drifted = %d, want 1", stats.Drifted)
	}
}

// --- Prometheus gauge plumbing on *Metrics ---

func TestMetrics_AttestationDriftGauge(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.SetAttestationDrift("drift.example", true)
	if v := testutil.ToFloat64(m.AttestationDrift.WithLabelValues("drift.example")); v != 1 {
		t.Errorf("atmos_relay_attestation_drift{domain=drift.example} = %v, want 1", v)
	}
	m.SetAttestationDrift("drift.example", false)
	if v := testutil.ToFloat64(m.AttestationDrift.WithLabelValues("drift.example")); v != 0 {
		t.Errorf("atmos_relay_attestation_drift{domain=drift.example} = %v, want 0 after resolve", v)
	}

	// The metric family carries the operator-facing name from the spec.
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	found := false
	for _, f := range families {
		if f.GetName() == "atmos_relay_attestation_drift" {
			found = true
		}
	}
	if !found {
		t.Error("metric family atmos_relay_attestation_drift not registered")
	}

	// Clear drops the series entirely (stale-domain cleanup).
	m.ClearAttestationDrift("drift.example")
	families, err = reg.Gather()
	if err != nil {
		t.Fatalf("Gather after clear: %v", err)
	}
	for _, f := range families {
		if f.GetName() == "atmos_relay_attestation_drift" && len(f.GetMetric()) != 0 {
			t.Errorf("atmos_relay_attestation_drift still has %d series after clear", len(f.GetMetric()))
		}
	}
}

// --- LabelChecker.QueryEffectiveActiveLabels (strict variant) ---

// The reconciler reuses the labeler queryLabels client but needs error
// propagation (QueryLabels swallows transport errors as nil,nil — that
// would read as "no labels" = false drift) and effective negation
// (latest record per val wins; a revoked label must not read as active).

func TestQueryEffectiveActiveLabels_ActiveLabels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	labels, err := checker.QueryEffectiveActiveLabels(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("QueryEffectiveActiveLabels: %v", err)
	}
	sort.Strings(labels)
	if len(labels) != 2 || labels[0] != "relay-member" || labels[1] != "verified-mail-operator" {
		t.Errorf("labels = %v, want [relay-member verified-mail-operator]", labels)
	}
}

func TestQueryEffectiveActiveLabels_NegatedLabelExcluded(t *testing.T) {
	// Issue then revoke: the historical record stream contains both;
	// the latest (neg=true) must win so the label reads inactive.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "verified-mail-operator", "neg": true},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	labels, err := checker.QueryEffectiveActiveLabels(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("QueryEffectiveActiveLabels: %v", err)
	}
	for _, l := range labels {
		if l == "verified-mail-operator" {
			t.Errorf("revoked verified-mail-operator reported active: %v", labels)
		}
	}
}

func TestQueryEffectiveActiveLabels_UnreachableReturnsError(t *testing.T) {
	checker := NewLabelChecker("http://127.0.0.1:1", &http.Client{Timeout: 100 * time.Millisecond})
	_, err := checker.QueryEffectiveActiveLabels(context.Background(), "did:plc:test")
	if err == nil {
		t.Error("want error for unreachable labeler (must not read as 'no labels')")
	}
}

func TestQueryEffectiveActiveLabels_Non200ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	_, err := checker.QueryEffectiveActiveLabels(context.Background(), "did:plc:test")
	if err == nil {
		t.Error("want error on labeler 500 (must not read as 'no labels')")
	}
}

func TestQueryEffectiveActiveLabels_MalformedBodyReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("{not json"))
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	_, err := checker.QueryEffectiveActiveLabels(context.Background(), "did:plc:test")
	if err == nil {
		t.Error("want error on undecodable labeler body")
	}
}

// End-to-end shape: reconciler driven against a real LabelChecker +
// httptest labeler — the integration the spec names ("reuse the
// existing queryLabels client in internal/relay/labelcheck.go").
func TestAttestationDrift_WithRealLabelChecker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		did := r.URL.Query().Get("uriPatterns")
		var labels []map[string]any
		if did == "did:plc:labeled" {
			labels = append(labels, map[string]any{"val": "verified-mail-operator", "neg": false})
		}
		json.NewEncoder(w).Encode(map[string]any{"labels": labels})
	}))
	defer srv.Close()

	store := &fakeDriftStore{members: []relaystore.MemberWithDomainSummary{
		activeMember("did:plc:labeled", "labeled.example"),
		activeMember("did:plc:unlabeled", "unlabeled.example"),
	}}
	metrics := newFakeDriftMetrics()
	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	r := NewAttestationDriftReconciler(AttestationDriftConfig{
		Store:   store,
		Labels:  checker,
		Metrics: metrics,
	})
	stats := r.SweepOnce(context.Background())

	if stats.Drifted != 1 {
		t.Fatalf("Drifted = %d, want 1", stats.Drifted)
	}
	if drifting, ok := metrics.state("labeled.example"); !ok || drifting {
		t.Errorf("labeled.example = (%v, %v), want (false, published)", drifting, ok)
	}
	if drifting, ok := metrics.state("unlabeled.example"); !ok || !drifting {
		t.Errorf("unlabeled.example = (%v, %v), want (true, published)", drifting, ok)
	}
}
