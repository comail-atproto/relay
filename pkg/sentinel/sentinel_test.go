// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// fakeClock is a monotonic test clock advanced explicitly. Lets the
// engine tests drive rotation without sleeping.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func setupStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func insertMember(t *testing.T, s *relaystore.Store, did, domain string) {
	t.Helper()
	// Backdate the test member well past the 48h new-sender window so
	// tests targeting non-new-sender rules don't accidentally trip
	// ruleNewSenderVelocity. Tests that specifically exercise the new
	// sender rule build their RuleContext directly with a fresh
	// MemberAge.
	insertMemberWithAge(t, s, did, domain, 30*24*time.Hour)
}

// sentinelTestEpoch is a FIXED anchor for member creation in tests. The age
// helpers backdate from this constant — never from time.Now() — so MemberAge
// (engineClock − member.CreatedAt) is deterministic. Backdating from the real
// clock made member age drift as wall-time advanced: once real-now crossed
// 2026-06-17 14:00 UTC the "30-days-old" member computed against the tests'
// fixed 2026-05-20 fake clock fell INSIDE the 48h new-sender window, so
// new_sender_velocity fired during rotation and blocked de-escalation — flaking
// the rotation tests (#1150). This epoch predates every engine test's fake
// clock so seeded members read as well-established (age ≫ 48h, deterministically).
var sentinelTestEpoch = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

func insertMemberWithAge(t *testing.T, s *relaystore.Store, did, domain string, age time.Duration) {
	t.Helper()
	created := sentinelTestEpoch.Add(-age)
	if err := relaystoretest.InsertMember(context.Background(), s, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: created, UpdatedAt: created,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(context.Background(), s, &relaystore.MemberDomain{
		Domain: domain, DID: did,
		APIKeyHash:  []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"),
		DKIMSelector: "sel1", CreatedAt: created,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
}

func TestNilEngineHooksAreNoOps(t *testing.T) {
	var e *Engine
	ctx := context.Background()
	// None of these should panic.
	e.RecordSubmission(ctx, "did:plc:x", 1, "fp")
	e.RecordBounce(ctx, "did:plc:x", "user@example.com")
	e.RecordComplaint(ctx, "did:plc:x")
	e.RecordRecipientAttempt(ctx, "did:plc:x", "user@example.com")
	e.Start(ctx)
	e.Stop()
	if e.Enabled() {
		t.Errorf("nil engine reports Enabled=true")
	}
}

func TestDisabledEngineHooksAreNoOps(t *testing.T) {
	s := setupStore(t)
	e := New(s, Config{Enabled: false}, nil)
	did := "did:plc:disabled-test-aaaaaaaaaa"
	insertMember(t, s, did, "disabled.example")

	e.RecordSubmission(context.Background(), did, 1, "fp")
	if _, err := s.GetSentinelProfile(context.Background(), did); !errors.Is(err, relaystore.ErrSentinelProfileNotFound) {
		t.Errorf("disabled engine should not create profile; got err=%v", err)
	}
}

func TestRecordSubmissionPersists(t *testing.T) {
	s := setupStore(t)
	e := New(s, Config{Enabled: true}, nil)
	did := "did:plc:record-sub-test-aaaaaaa"
	insertMember(t, s, did, "rec.example")

	e.RecordSubmission(context.Background(), did, 5, "fp1")
	p, err := s.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 5 {
		t.Errorf("WindowSends = %d, want 5", p.WindowSends)
	}
}

func TestTickRotatesElapsedWindow(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:        true,
		TickInterval:   time.Second,
		TickBudget:     500 * time.Millisecond,
		WindowDuration: 10 * time.Minute,
		EMAAlphaSlow:   0.1,
		EMAAlphaFast:   0.3,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	did := "did:plc:rotate-test-aaaaaaaaa"
	insertMember(t, s, did, "rot.example")

	// Submit at T=0 with a non-trivial volume.
	if err := s.RecordSentinelSubmission(context.Background(), did, 60, "fp-rot", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.RecordSentinelBounce(context.Background(), did, "rh", clk.Now()); err != nil {
		t.Fatalf("bounce: %v", err)
	}

	// Advance past the window; the tick should rotate.
	clk.Advance(11 * time.Minute)
	e.runTick(context.Background())

	p, err := s.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.CompletedWindows != 1 {
		t.Errorf("CompletedWindows = %d, want 1", p.CompletedWindows)
	}
	if p.WindowSends != 0 || p.WindowBounces != 0 {
		t.Errorf("counters not reset: sends=%d bounces=%d", p.WindowSends, p.WindowBounces)
	}
	// HourlyVolume EMA = alpha*observation = 0.1 * 60 = 6.0
	if math.Abs(p.EMAHourlyVolume-6.0) > 1e-6 {
		t.Errorf("EMAHourlyVolume = %v, want ~6.0", p.EMAHourlyVolume)
	}
	// BounceRate EMA = alpha*observation = 0.3 * (1/60)
	expectedBR := 0.3 * (1.0 / 60.0)
	if math.Abs(p.EMABounceRate-expectedBR) > 1e-6 {
		t.Errorf("EMABounceRate = %v, want ~%v", p.EMABounceRate, expectedBR)
	}
}

// TestTickRotationKeepsEventsRecordedAfterSnapshot covers the
// snapshot-to-rotation race. runTick snapshots every profile with
// ListSentinelProfiles and rotates later; hook UPDATEs that land in
// between belong to the new window and must survive the rotation. The
// clock seam is first called right after the snapshot, so recording
// events from inside it interleaves them deterministically between the
// rotation read and the rotation write.
func TestTickRotationKeepsEventsRecordedAfterSnapshot(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:        true,
		TickInterval:   time.Second,
		TickBudget:     500 * time.Millisecond,
		WindowDuration: 10 * time.Minute,
		EMAAlphaSlow:   0.1,
		EMAAlphaFast:   0.3,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)}

	const did = "did:plc:rotate-race-test-aaaaaa"
	insertMember(t, s, did, "rot-race.example")
	ctx := context.Background()

	if err := s.RecordSentinelSubmission(ctx, did, 60, "fp-old", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.RecordSentinelBounce(ctx, did, "rh-old", clk.Now()); err != nil {
		t.Fatalf("bounce: %v", err)
	}
	clk.Advance(11 * time.Minute)

	injected := false
	e.SetClock(func() time.Time {
		if !injected {
			injected = true
			if err := s.RecordSentinelSubmission(ctx, did, 7, "fp-new", clk.Now()); err != nil {
				t.Errorf("concurrent submission: %v", err)
			}
			if err := s.RecordSentinelBounce(ctx, did, "rh-new", clk.Now()); err != nil {
				t.Errorf("concurrent bounce: %v", err)
			}
			if err := s.RecordSentinelComplaint(ctx, did, clk.Now()); err != nil {
				t.Errorf("concurrent complaint: %v", err)
			}
		}
		return clk.Now()
	})
	e.runTick(ctx)
	if !injected {
		t.Fatal("clock seam was never called; events were not interleaved")
	}

	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.CompletedWindows != 1 {
		t.Fatalf("CompletedWindows = %d, want 1 (rotation did not happen)", p.CompletedWindows)
	}
	// The completed window is still measured from the snapshot alone.
	if math.Abs(p.EMAHourlyVolume-6.0) > 1e-6 {
		t.Errorf("EMAHourlyVolume = %v, want ~6.0 from the 60-send snapshot", p.EMAHourlyVolume)
	}
	if p.WindowSends != 7 || p.WindowBounces != 1 || p.WindowComplaints != 1 {
		t.Errorf("events recorded after the snapshot were lost by rotation: sends=%d bounces=%d complaints=%d, want 7/1/1",
			p.WindowSends, p.WindowBounces, p.WindowComplaints)
	}
}

func TestTickIdleWindowPreservesLearnedBaselines(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:        true,
		WindowDuration: time.Hour,
		EMAAlphaSlow:   0.1,
		EMAAlphaFast:   0.3,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	const did = "did:plc:idle-baseline-test-aaaa"
	insertMember(t, s, did, "idle-baseline.example")
	if err := s.RecordSentinelSubmission(context.Background(), did, 1, "", clk.Now()); err != nil {
		t.Fatalf("create profile: %v", err)
	}
	if err := s.RotateSentinelWindow(context.Background(), relaystore.RotatedSentinelWindow{
		MemberDID:           did,
		EMAHourlyVolume:     20,
		EMABounceRate:       0.04,
		EMAComplaintRate:    0.002,
		EMARecipientEntropy: 1.5,
		EMASendHourEntropy:  2.0,
		NewWindowStart:      clk.Now(),
		CompletedWindows:    48,
		UpdatedAt:           clk.Now(),
		ObservedSends:       1,
	}); err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	if err := s.UpdateSentinelHourlyBaseline(context.Background(), did, 12, 20); err != nil {
		t.Fatalf("seed hourly baseline: %v", err)
	}

	clk.Advance(61 * time.Minute)
	e.runTick(context.Background())

	p, err := s.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.EMAHourlyVolume != 20 || p.EMABounceRate != 0.04 ||
		p.EMAComplaintRate != 0.002 || p.EMARecipientEntropy != 1.5 ||
		p.EMASendHourEntropy != 2.0 {
		t.Errorf("idle rotation changed EMAs: %+v", p)
	}
	if p.CompletedWindows != 48 {
		t.Errorf("CompletedWindows = %d, want 48 after an idle rotation", p.CompletedWindows)
	}
	hourly, err := s.GetSentinelHourlyBaseline(context.Background(), did, 12)
	if err != nil {
		t.Fatalf("GetSentinelHourlyBaseline: %v", err)
	}
	if hourly == nil || hourly.EMAVolume != 20 || hourly.Observations != 1 {
		t.Errorf("idle rotation changed hourly baseline: %+v", hourly)
	}
}

func TestQuietWindowsDoNotTurnNormalVolumeIntoSpike(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:               true,
		WindowDuration:        time.Hour,
		EMAAlphaSlow:          0.1,
		EMAAlphaFast:          0.3,
		MinWindowsForEmaRules: 48,
		MinSendsForDetection:  10,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 19, 0, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	const did = "did:plc:quiet-gap-test-aaaaaaaa"
	insertMember(t, s, did, "quiet-gap.example")
	if err := s.RecordSentinelSubmission(context.Background(), did, 1, "", clk.Now()); err != nil {
		t.Fatalf("create profile: %v", err)
	}
	if err := s.RotateSentinelWindow(context.Background(), relaystore.RotatedSentinelWindow{
		MemberDID:        did,
		EMAHourlyVolume:  20,
		NewWindowStart:   clk.Now(),
		CompletedWindows: 48,
		UpdatedAt:        clk.Now(),
		ObservedSends:    1,
	}); err != nil {
		t.Fatalf("seed profile: %v", err)
	}

	for range 12 {
		clk.Advance(61 * time.Minute)
		e.runTick(context.Background())
	}
	if err := s.RecordSentinelSubmission(context.Background(), did, 20, "", clk.Now()); err != nil {
		t.Fatalf("record normal volume: %v", err)
	}
	e.runTick(context.Background())

	alerts, err := s.ListSentinelAlerts(context.Background(), relaystore.SentinelAlertFilter{MemberDID: did})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	for _, alert := range alerts {
		if alert.RuleName == "volume_spike" {
			t.Fatalf("normal volume fired after a quiet gap: %+v", alert)
		}
	}
}

func TestTickDoesNotRotateUnelapsedWindow(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:        true,
		WindowDuration: 1 * time.Hour,
		EMAAlphaSlow:   0.1,
		EMAAlphaFast:   0.3,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	did := "did:plc:no-rotate-test-aaaaaaa"
	insertMember(t, s, did, "norot.example")

	if err := s.RecordSentinelSubmission(context.Background(), did, 3, "fp", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}

	// Advance well under window — no rotation.
	clk.Advance(30 * time.Minute)
	e.runTick(context.Background())

	p, err := s.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.CompletedWindows != 0 {
		t.Errorf("CompletedWindows = %d, want 0 (window not yet elapsed)", p.CompletedWindows)
	}
	if p.WindowSends != 3 {
		t.Errorf("WindowSends = %d, want 3 (counters preserved across non-rotating tick)", p.WindowSends)
	}
}

func TestStartStopLifecycle(t *testing.T) {
	s := setupStore(t)
	cfg := Config{
		Enabled:        true,
		TickInterval:   50 * time.Millisecond,
		TickBudget:     20 * time.Millisecond,
		WindowDuration: time.Hour,
		EMAAlphaSlow:   0.1,
		EMAAlphaFast:   0.3,
	}
	e := New(s, cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Start(ctx)
	// Give the loop a beat to enter at least one tick cycle.
	time.Sleep(80 * time.Millisecond)
	e.Stop()

	select {
	case <-e.done:
		// expected — Stop() returned only after the loop exited.
	default:
		t.Errorf("done channel not closed after Stop()")
	}
}

func TestHashRecipientIsCaseInsensitive(t *testing.T) {
	a := hashRecipient("User@Example.com")
	b := hashRecipient("user@example.com")
	if a != b {
		t.Errorf("hashRecipient should lowercase: %q != %q", a, b)
	}
	if hashRecipient("") != "" {
		t.Errorf("hashRecipient empty input must return empty")
	}
}

func TestShouldRotateZeroWindowStart(t *testing.T) {
	p := relaystore.SentinelProfile{}
	if shouldRotate(p, time.Now(), time.Hour) {
		t.Errorf("zero WindowStart should not rotate")
	}
}
