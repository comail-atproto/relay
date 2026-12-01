// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// fakePauseStore is a hand-rolled minimal store double for the
// evaluator. Counters + simple in-memory pause state. Returning real
// values from GetDomainPauseInfo without touching SQLite keeps these
// tests fast and isolated from migrations / schema state.
type fakePauseStore struct {
	members []relaystore.MemberWithDomainSummary
	// counts: key = memberDID + "|" + domain → (total, bounced, complaints)
	counts map[string]struct{ total, bounced, complaints int64 }
	// paused tracks the in-memory state.
	paused map[string]struct {
		at     time.Time
		reason string
	}
	// pauseCallErr lets tests inject a transient PauseDomain failure.
	pauseCallErr error
	// pauseCalls captures every PauseDomain invocation for assertions.
	pauseCalls []pauseCall
	// listErr injects a transient ListMembersWithDomains failure.
	listErr error
}

type pauseCall struct {
	domain string
	reason string
}

func newFakePauseStore() *fakePauseStore {
	return &fakePauseStore{
		counts: map[string]struct{ total, bounced, complaints int64 }{},
		paused: map[string]struct {
			at     time.Time
			reason string
		}{},
	}
}

func (s *fakePauseStore) ListMembersWithDomains(_ context.Context) ([]relaystore.MemberWithDomainSummary, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.members, nil
}

func (s *fakePauseStore) GetMessageCountsForDomain(_ context.Context, did, domain string, _ time.Time) (int64, int64, error) {
	c := s.counts[did+"|"+domain]
	return c.total, c.bounced, nil
}

func (s *fakePauseStore) GetComplaintCountForDomain(_ context.Context, did, domain string, _ time.Time) (int64, error) {
	c := s.counts[did+"|"+domain]
	return c.complaints, nil
}

func (s *fakePauseStore) GetDomainPauseInfo(_ context.Context, domain string) (time.Time, string, bool, error) {
	if p, ok := s.paused[domain]; ok {
		return p.at, p.reason, true, nil
	}
	return time.Time{}, "", false, nil
}

func (s *fakePauseStore) PauseDomain(_ context.Context, domain, reason string) error {
	if s.pauseCallErr != nil {
		return s.pauseCallErr
	}
	s.pauseCalls = append(s.pauseCalls, pauseCall{domain, reason})
	s.paused[domain] = struct {
		at     time.Time
		reason string
	}{time.Now().UTC(), reason}
	return nil
}

func (s *fakePauseStore) setCounts(did, domain string, total, bounced int64) {
	c := s.counts[did+"|"+domain]
	c.total, c.bounced = total, bounced
	s.counts[did+"|"+domain] = c
}

func (s *fakePauseStore) setComplaints(did, domain string, complaints int64) {
	c := s.counts[did+"|"+domain]
	c.complaints = complaints
	s.counts[did+"|"+domain] = c
}

func (s *fakePauseStore) addMember(did string, domains ...string) {
	m := relaystore.MemberWithDomainSummary{}
	m.DID = did
	m.Domains = domains
	s.members = append(s.members, m)
}

// addMemberWithPlan is the per-plan test helper for chainlink #535. The
// plan-aware evaluator keys its threshold + min-msg maps off
// member.Plan; existing tests that don't care about tiering continue
// to use addMember (which leaves Plan empty so the legacy
// single-threshold path is exercised).
func (s *fakePauseStore) addMemberWithPlan(did, plan string, domains ...string) {
	m := relaystore.MemberWithDomainSummary{}
	m.DID = did
	m.Plan = plan
	m.Domains = domains
	s.members = append(s.members, m)
}

// fakeReputationMetrics captures Set* calls so tests can assert that
// the per-domain gauges are published on every evaluation tick.
type fakeReputationMetrics struct {
	bounce    map[string]float64
	complaint map[string]float64
}

func newFakeReputationMetrics() *fakeReputationMetrics {
	return &fakeReputationMetrics{
		bounce:    map[string]float64{},
		complaint: map[string]float64{},
	}
}

func (m *fakeReputationMetrics) SetDomainBounceRate(domain string, rate float64) {
	m.bounce[domain] = rate
}

func (m *fakeReputationMetrics) SetDomainComplaintRate(domain string, rate float64) {
	m.complaint[domain] = rate
}

// fixedNow is the wall-clock anchor every test uses so the "since"
// parameter to GetMessageCountsForDomain is deterministic across
// runs. The fake ignores `since` anyway, but threading the now
// function through proves the production wiring works.
var fixedNow = func() time.Time {
	return time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
}

func newTestEvaluator(s *fakePauseStore) *DomainPauseEvaluator {
	return NewDomainPauseEvaluator(DomainPauseConfig{
		Store:              s,
		BounceThreshold:    0.05,
		ComplaintThreshold: DefaultComplaintRateThreshold,
		MinSends:           10,
		Window:             24 * time.Hour,
		Interval:           15 * time.Minute,
		Now:                fixedNow,
	})
}

func newTestEvaluatorWithMetrics(s *fakePauseStore, m domainReputationMetrics) *DomainPauseEvaluator {
	return NewDomainPauseEvaluator(DomainPauseConfig{
		Store:              s,
		BounceThreshold:    0.05,
		ComplaintThreshold: DefaultComplaintRateThreshold,
		MinSends:           10,
		Window:             24 * time.Hour,
		Interval:           15 * time.Minute,
		Metrics:            m,
		Now:                fixedNow,
	})
}

// --- bounce-pause-triggering paths ----------------------------------------

func TestEvaluator_PausesOnBounceThresholdBreach(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "bouncy.example")
	// 36 messages, 3 bounced = 8.3% > 5% threshold.
	s.setCounts("did:plc:m1", "bouncy.example", 36, 3)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("want 1 pause call, got %d (%+v)", len(s.pauseCalls), s.pauseCalls)
	}
	if s.pauseCalls[0].domain != "bouncy.example" {
		t.Fatalf("paused wrong domain: %q", s.pauseCalls[0].domain)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "bounce rate") {
		t.Fatalf("reason missing 'bounce rate': %q", s.pauseCalls[0].reason)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "8.3%") {
		t.Fatalf("reason missing computed rate: %q", s.pauseCalls[0].reason)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "3/36") {
		t.Fatalf("reason missing bounced/total: %q", s.pauseCalls[0].reason)
	}
}

func TestEvaluator_DoesNotPauseForAnIsolatedHardBounce(t *testing.T) {
	for _, bounced := range []int64{1, 2} {
		t.Run(fmt.Sprintf("%d hard bounces", bounced), func(t *testing.T) {
			s := newFakePauseStore()
			s.addMember("did:plc:smallforum", "forum.example")
			s.setCounts("did:plc:smallforum", "forum.example", 20, bounced)
			metrics := newFakeReputationMetrics()
			newTestEvaluatorWithMetrics(s, metrics).EvaluateOnce(t.Context())
			if len(s.pauseCalls) != 0 {
				t.Fatalf("isolated hard failures paused the domain: %+v", s.pauseCalls)
			}
			if got := metrics.bounce["forum.example"]; got != float64(bounced)/20 {
				t.Fatalf("bounce rate = %v, want actual rate %v", got, float64(bounced)/20)
			}
		})
	}
}

func TestEvaluator_HardBounceFloorDoesNotDisableComplaintPauses(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:complaint", "forum.example")
	s.setCounts("did:plc:complaint", "forum.example", 20, 1)
	s.setComplaints("did:plc:complaint", "forum.example", 1)
	newTestEvaluator(s).EvaluateOnce(t.Context())
	if len(s.pauseCalls) != 1 || !strings.Contains(s.pauseCalls[0].reason, "complaint rate") {
		t.Fatalf("complaint enforcement changed: %+v", s.pauseCalls)
	}
}

func TestEvaluator_PausesAtThresholdWithSeveralHardBounces(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:repeat", "forum.example")
	s.setCounts("did:plc:repeat", "forum.example", 60, 3)
	newTestEvaluator(s).EvaluateOnce(t.Context())
	if len(s.pauseCalls) != 1 {
		t.Fatalf("repeated hard failures did not pause: %+v", s.pauseCalls)
	}
}

func TestEvaluator_SkipsBelowMinSends(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "lowvol.example")
	// 9 messages with 5 bounces = 55% bounce rate, but below MinSends=10.
	s.setCounts("did:plc:m1", "lowvol.example", 9, 5)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("paused on low-volume domain: %+v", s.pauseCalls)
	}
}

func TestEvaluator_SkipsBelowThreshold(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "clean.example")
	// 100 messages, 4 bounces = 4% < 5% threshold.
	s.setCounts("did:plc:m1", "clean.example", 100, 4)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("paused on under-threshold domain: %+v", s.pauseCalls)
	}
}

func TestEvaluator_SkipsAlreadyPaused(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "stale.example")
	s.setCounts("did:plc:m1", "stale.example", 100, 50) // 50% — would normally trigger
	// Already paused (e.g. manual op pause from earlier).
	s.paused["stale.example"] = struct {
		at     time.Time
		reason string
	}{fixedNow().Add(-time.Hour), "ops manual pause"}

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("re-paused already-paused domain: %+v", s.pauseCalls)
	}
}

// --- complaint-pause-triggering paths -------------------------------------

// TestEvaluator_PausesOnComplaintThresholdBreach is the core #580
// acceptance case: clean bounce rate, dirty complaint rate.
func TestEvaluator_PausesOnComplaintThresholdBreach(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "spammy.example")
	// 10,000 sends, 10 complaints = 0.10% > 0.08% paid threshold.
	// Zero bounces so the bounce path is clean.
	s.setCounts("did:plc:m1", "spammy.example", 10000, 0)
	s.setComplaints("did:plc:m1", "spammy.example", 10)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("want 1 pause call, got %d (%+v)", len(s.pauseCalls), s.pauseCalls)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "complaint rate") {
		t.Fatalf("reason missing 'complaint rate': %q", s.pauseCalls[0].reason)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "10/10000") {
		t.Fatalf("reason missing complaints/total: %q", s.pauseCalls[0].reason)
	}
}

// TestEvaluator_ComplaintRateAtExactThresholdPauses pins the >= vs <
// boundary: exactly at threshold counts as a breach (mirrors the
// bounce-rate >= behavior).
func TestEvaluator_ComplaintRateAtExactThresholdPauses(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "edge.example")
	// 10,000 sends, 8 complaints = exactly 0.08% — equals threshold.
	s.setCounts("did:plc:m1", "edge.example", 10000, 0)
	s.setComplaints("did:plc:m1", "edge.example", 8)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("at-threshold complaint rate should pause (mirrors bounce >=); got pauseCalls=%+v", s.pauseCalls)
	}
}

func TestEvaluator_SkipsBelowComplaintThreshold(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "okay.example")
	// 10,000 sends, 7 complaints = 0.07% < 0.08% paid threshold.
	s.setCounts("did:plc:m1", "okay.example", 10000, 0)
	s.setComplaints("did:plc:m1", "okay.example", 7)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("paused on under-threshold complaint rate: %+v", s.pauseCalls)
	}
}

func TestEvaluator_ComplaintMinSendsGuard(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "tiny.example")
	// 5 sends, 5 complaints = 100% complaint rate, but min-sends gate (10)
	// suppresses the pause. Defends against tiny-denominator false positives.
	s.setCounts("did:plc:m1", "tiny.example", 5, 0)
	s.setComplaints("did:plc:m1", "tiny.example", 5)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("paused below min-sends despite 100%% complaints: %+v", s.pauseCalls)
	}
}

// TestEvaluator_FreeTierComplaintThresholdViaResolver verifies the
// tier-aware threshold pathway. A complaint rate of 0.06% trips the
// free-tier (0.05%) but not the paid default (0.08%).
func TestEvaluator_FreeTierComplaintThresholdViaResolver(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:free", "free.example")
	s.addMember("did:plc:paid", "paid.example")
	// Both at 0.06% complaint rate.
	s.setCounts("did:plc:free", "free.example", 10000, 0)
	s.setComplaints("did:plc:free", "free.example", 6)
	s.setCounts("did:plc:paid", "paid.example", 10000, 0)
	s.setComplaints("did:plc:paid", "paid.example", 6)

	resolver := func(memberDID, _ string) float64 {
		if memberDID == "did:plc:free" {
			return FreeTierComplaintRateThreshold
		}
		return 0 // use default
	}
	e := NewDomainPauseEvaluator(DomainPauseConfig{
		Store:                 s,
		ComplaintThresholdFor: resolver,
		MinSends:              10,
		Window:                24 * time.Hour,
		Now:                   fixedNow,
	})
	e.EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("want exactly 1 pause (free tier only), got %d: %+v", len(s.pauseCalls), s.pauseCalls)
	}
	if s.pauseCalls[0].domain != "free.example" {
		t.Fatalf("paused wrong domain (expected free.example): %q", s.pauseCalls[0].domain)
	}
}

// TestEvaluator_BounceWinsWhenBothTrip verifies the ordering contract:
// when both bounce and complaint rates breach, the bounce rate trips
// first because it's checked first in evaluateDomain. The reason
// string names "bounce rate", not "complaint rate".
func TestEvaluator_BounceWinsWhenBothTrip(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "doublebad.example")
	// 100 sends, 10 bounces (10% — over 5% bounce threshold)
	// AND 5 complaints (5% — vastly over 0.08% complaint threshold).
	s.setCounts("did:plc:m1", "doublebad.example", 100, 10)
	s.setComplaints("did:plc:m1", "doublebad.example", 5)

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("want 1 pause call, got %d (%+v)", len(s.pauseCalls), s.pauseCalls)
	}
	if !strings.Contains(s.pauseCalls[0].reason, "bounce rate") {
		t.Fatalf("first-trip wins is documented as bounce; reason=%q", s.pauseCalls[0].reason)
	}
	if strings.Contains(s.pauseCalls[0].reason, "complaint rate") {
		t.Fatalf("reason should NOT mention complaint when bounce trips first: %q", s.pauseCalls[0].reason)
	}
}

// --- metrics emission -----------------------------------------------------

func TestEvaluator_PublishesPerDomainGauges(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "watch.example")
	s.setCounts("did:plc:m1", "watch.example", 10000, 200) // 2% bounce
	s.setComplaints("did:plc:m1", "watch.example", 4)      // 0.04% complaint

	m := newFakeReputationMetrics()
	newTestEvaluatorWithMetrics(s, m).EvaluateOnce(context.Background())

	if got := m.bounce["watch.example"]; got < 0.0199 || got > 0.0201 {
		t.Errorf("bounce gauge = %v, want ~0.02", got)
	}
	if got := m.complaint["watch.example"]; got < 0.0003 || got > 0.00041 {
		t.Errorf("complaint gauge = %v, want ~0.0004", got)
	}
	if len(s.pauseCalls) != 0 {
		t.Fatalf("clean domain paused: %+v", s.pauseCalls)
	}
}

func TestEvaluator_BelowMinSendsResetsGaugesToZero(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "small.example")
	// Below min-sends gate (5 < 10), but with bounces + complaints.
	s.setCounts("did:plc:m1", "small.example", 5, 1)
	s.setComplaints("did:plc:m1", "small.example", 1)

	m := newFakeReputationMetrics()
	newTestEvaluatorWithMetrics(s, m).EvaluateOnce(context.Background())

	if m.bounce["small.example"] != 0 {
		t.Errorf("bounce gauge below min-sends = %v, want 0", m.bounce["small.example"])
	}
	if m.complaint["small.example"] != 0 {
		t.Errorf("complaint gauge below min-sends = %v, want 0", m.complaint["small.example"])
	}
}

// --- multi-domain / multi-member -----------------------------------------

func TestEvaluator_PausesOnlyTheBadDomain(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "good.example", "bad.example")
	s.setCounts("did:plc:m1", "good.example", 100, 1) // 1% — fine
	s.setCounts("did:plc:m1", "bad.example", 100, 10) // 10% — over

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 1 {
		t.Fatalf("want 1 pause, got %d: %+v", len(s.pauseCalls), s.pauseCalls)
	}
	if s.pauseCalls[0].domain != "bad.example" {
		t.Fatalf("paused wrong domain: %q", s.pauseCalls[0].domain)
	}
}

func TestEvaluator_PausesAcrossMembers(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "m1.example")
	s.addMember("did:plc:m2", "m2.example")
	s.setCounts("did:plc:m1", "m1.example", 50, 5) // 10% — over
	s.setCounts("did:plc:m2", "m2.example", 50, 5) // 10% — over

	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 2 {
		t.Fatalf("want 2 pauses, got %d: %+v", len(s.pauseCalls), s.pauseCalls)
	}
}

// --- error handling ------------------------------------------------------

func TestEvaluator_ListErrorReturnsCleanly(t *testing.T) {
	s := newFakePauseStore()
	s.listErr = errors.New("simulated DB hiccup")

	// Should not panic; sweep is just a no-op for this tick.
	newTestEvaluator(s).EvaluateOnce(context.Background())

	if len(s.pauseCalls) != 0 {
		t.Fatalf("paused despite list error: %+v", s.pauseCalls)
	}
}

func TestEvaluator_PauseErrorDoesntHaltSweep(t *testing.T) {
	s := newFakePauseStore()
	s.addMember("did:plc:m1", "first.example", "second.example")
	s.setCounts("did:plc:m1", "first.example", 100, 10)
	s.setCounts("did:plc:m1", "second.example", 100, 10)
	s.pauseCallErr = errors.New("transient pause failure")

	// Should not panic; both domains attempted (we don't see in pauseCalls
	// because pauseCallErr returns before append, but we can check that
	// EvaluateOnce completes without hanging on the first domain).
	done := make(chan struct{})
	go func() {
		newTestEvaluator(s).EvaluateOnce(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("EvaluateOnce hung on pause error")
	}
}

// --- config defaults -----------------------------------------------------

func TestNewDomainPauseEvaluator_DefaultsFillIn(t *testing.T) {
	s := newFakePauseStore()
	// All zero-value config except Store.
	e := NewDomainPauseEvaluator(DomainPauseConfig{Store: s})
	if e.bounceThreshold != DefaultBounceRateThreshold {
		t.Errorf("bounceThreshold = %v, want %v", e.bounceThreshold, DefaultBounceRateThreshold)
	}
	if e.complaintThreshold != DefaultComplaintRateThreshold {
		t.Errorf("complaintThreshold = %v, want %v", e.complaintThreshold, DefaultComplaintRateThreshold)
	}
	if e.minSends <= 0 {
		t.Errorf("minSends zero: %v", e.minSends)
	}
	if e.window <= 0 {
		t.Errorf("window zero: %v", e.window)
	}
	if e.interval <= 0 {
		t.Errorf("interval zero: %v", e.interval)
	}
	if e.now == nil {
		t.Error("now nil")
	}
	if e.metrics == nil {
		t.Error("metrics nil; should fall back to noop recorder")
	}
}

// panickyPauseStore wraps fakePauseStore but panics on
// ListMembersWithDomains. Used to drive the evaluator's loop into a
// panicking code path so the test can verify Start's deferred recover
// (via relay.GoSafe) keeps the process alive.
type panickyPauseStore struct {
	*fakePauseStore
	hits int
}

func (p *panickyPauseStore) ListMembersWithDomains(ctx context.Context) ([]relaystore.MemberWithDomainSummary, error) {
	p.hits++
	panic("simulated panic from store")
}

// TestDomainPauseEvaluator_StartSurvivesPanic — chainlink #602. The
// background goroutine spawned by Start must not propagate a panic to
// the runtime. Pre-fix, Start launched a raw `go e.loop(ctx)` with no
// recover, so any panic inside loop/EvaluateOnce (e.g. a nil deref in
// a store implementation, a poisoned member row, a regression in
// relaystore) would terminate the entire relay process — taking down
// SMTP, the public listener, and every other background worker.
//
// With Start wrapped in GoSafe, the panic is recovered, logged, and
// counted (when a recorder is wired). The test process continues
// executing the assertions below.
func TestDomainPauseEvaluator_StartSurvivesPanic(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)

	store := &panickyPauseStore{fakePauseStore: newFakePauseStore()}
	e := NewDomainPauseEvaluator(DomainPauseConfig{
		Store:              store,
		BounceThreshold:    0.05,
		ComplaintThreshold: DefaultComplaintRateThreshold,
		MinSends:           10,
		Window:             24 * time.Hour,
		Interval:           1 * time.Hour, // long: the immediate first tick is what we exercise
		Now:                fixedNow,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	e.Start(ctx)

	// Wait for the goroutine's panic to be caught and counted. If
	// recover is missing, this test process dies before awaitCount
	// returns.
	awaitCount(t, rec, "domain_pause.loop", 1)

	// Process is still alive — confirm we can do useful work after
	// the panic landed.
	if store.hits == 0 {
		t.Fatal("panicky store was never called")
	}
}

func TestEvaluateOnce_PlansUseTheSameBounceThreshold(t *testing.T) {
	for _, plan := range []string{relaystore.PlanSelfHost, relaystore.PlanPersonal, relaystore.PlanBusiness, relaystore.PlanAgency, ""} {
		t.Run(plan, func(t *testing.T) {
			s := newFakePauseStore()
			s.addMemberWithPlan("did:web:sender.example.test", plan, "sender.example.test")
			s.setCounts("did:web:sender.example.test", "sender.example.test", 100, 4)
			evaluator := NewDomainPauseEvaluator(DomainPauseConfig{Store: s, Now: fixedNow})
			evaluator.EvaluateOnce(context.Background())
			if len(s.pauseCalls) != 0 {
				t.Fatalf("plan changed threshold: %+v", s.pauseCalls)
			}
			s.setCounts("did:web:sender.example.test", "sender.example.test", 100, 5)
			evaluator.EvaluateOnce(context.Background())
			if len(s.pauseCalls) != 1 {
				t.Fatalf("missing pause at shared threshold: %+v", s.pauseCalls)
			}
		})
	}
}
