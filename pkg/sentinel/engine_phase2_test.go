// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestTickFiresBounceSurgeAndPersists exercises the full per-tick path
// with a real store: hook records a bounce-heavy window, the tick
// evaluates rules, the alerter persists an alert, and the profile's
// tier is updated to red.
func TestTickFiresBounceSurgeAndPersists(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:engine2-test-aaaaaaaaa"
	insertMember(t, s, did, "engine2.example")

	cfg := Config{
		Enabled:              true,
		TickInterval:         time.Second,
		TickBudget:           500 * time.Millisecond,
		WindowDuration:       10 * time.Minute,
		EMAAlphaSlow:         0.1,
		EMAAlphaFast:         0.3,
		MinSendsForDetection: 10,
		AlertDedupWindow:     time.Hour,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	ctx := context.Background()

	// Force a profile with absolute-red-tripping numbers (no maturity needed).
	if err := s.RecordSentinelSubmission(ctx, did, 100, "fp1", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}
	for i := 0; i < 20; i++ {
		if err := s.RecordSentinelBounce(ctx, did, "rh"+string(rune('a'+i)), clk.Now()); err != nil {
			t.Fatalf("bounce: %v", err)
		}
	}

	e.runTick(ctx)

	alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(alerts) == 0 {
		t.Fatalf("expected at least one alert, got 0")
	}
	foundRedBounce := false
	for _, a := range alerts {
		if a.RuleName == "bounce_surge" && a.AlertTier == TierRed {
			foundRedBounce = true
			break
		}
	}
	if !foundRedBounce {
		t.Errorf("expected red bounce_surge alert, got %+v", alerts)
	}

	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.Tier != TierRed {
		t.Errorf("tier = %s, want red after red-alert fired", p.Tier)
	}
}

func TestTransactionalBypassAlertsWithoutChangingSenderTrust(t *testing.T) {
	s := setupStore(t)
	ctx := t.Context()
	const did = "did:plc:transactional-bypass"
	insertMember(t, s, did, "bypass.example")
	e := New(s, Config{
		Enabled:                  true,
		EnforcementEnabled:       true,
		WindowDuration:           time.Hour,
		YellowAutoResolveWindows: 2,
	}, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)
	if err := s.RecordSentinelSubmissionWithBypasses(ctx, did, 60, 50, "", clk.Now()); err != nil {
		t.Fatal(err)
	}

	e.runTick(ctx)

	member, err := s.GetMember(ctx, did)
	if err != nil || member == nil || member.Status != relaystore.StatusActive {
		t.Errorf("member = %+v, error = %v, want active sender", member, err)
	}
	signal, err := e.GetTrustSignal(ctx, did)
	if err != nil || signal == nil || signal.Tier != TierGreen || signal.AnomalyCount != 0 {
		t.Errorf("trust signal = %+v, error = %v, want green tier with no anomalies", signal, err)
	}

	clk.Advance(time.Hour)
	e.runTick(ctx)

	profile, err := s.GetSentinelProfile(ctx, did)
	if err != nil || profile.Tier != TierGreen || profile.CleanWindows != 1 {
		t.Errorf("profile = %+v, error = %v, want green tier with one clean window", profile, err)
	}
	alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{
		MemberDID: did, RuleName: relaystore.SentinelRuleTransactionalBypass,
	})
	if err != nil || len(alerts) != 1 || alerts[0].AlertTier != TierRed {
		t.Errorf("bypass alerts = %+v, error = %v, want one red alert", alerts, err)
	}
}

// TestRotationDeEscalatesAfterCleanWindows verifies the auto-resolve
// counter increments correctly and a yellow sender drops to green after
// 2 clean windows with sends.
func TestRotationDeEscalatesAfterCleanWindows(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:deesc-test-aaaaaaaaaaa"
	insertMember(t, s, did, "deesc.example")

	cfg := Config{
		Enabled:                  true,
		WindowDuration:           5 * time.Minute,
		EMAAlphaSlow:             0.1,
		EMAAlphaFast:             0.3,
		MinSendsForDetection:     10,
		AlertDedupWindow:         time.Hour,
		YellowAutoResolveWindows: 2,
		OrangeAutoResolveWindows: 4,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	ctx := context.Background()

	// Plant a profile already at yellow with one clean window already accrued.
	if err := s.RecordSentinelSubmission(ctx, did, 1, "fp", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.UpdateSentinelTier(ctx, did, TierYellow, 1, clk.Now()); err != nil {
		t.Fatalf("UpdateSentinelTier: %v", err)
	}
	// Some sends so the window isn't empty, but BELOW the new_sender_velocity
	// yellow threshold (>=5 sends for a <48h sender). The de-escalation test
	// needs a genuinely CLEAN window: at >=5 the velocity rule re-fires yellow
	// every tick, the window never counts as clean, and a still-ramping new
	// sender (correctly) never de-escalates. 3 sends = under load, no fire.
	for i := 0; i < 3; i++ {
		if err := s.RecordSentinelSubmission(ctx, did, 1, "fp", clk.Now()); err != nil {
			t.Fatalf("submission %d: %v", i, err)
		}
	}

	// Advance past the window.
	clk.Advance(6 * time.Minute)
	e.runTick(ctx)

	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.Tier != TierGreen {
		t.Errorf("tier = %s, want green after 2 clean windows", p.Tier)
	}
}

func TestRotationToGreenResolvesOnlyTierAlerts(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:green-resolve-test-aaaaa"
	insertMember(t, s, did, "green.example")

	cfg := Config{
		Enabled:                  true,
		WindowDuration:           5 * time.Minute,
		EMAAlphaSlow:             0.1,
		EMAAlphaFast:             0.3,
		MinSendsForDetection:     10,
		AlertDedupWindow:         time.Hour,
		YellowAutoResolveWindows: 2,
		OrangeAutoResolveWindows: 4,
	}
	e := New(s, cfg, nil)
	clk := &fakeClock{now: time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)}
	e.SetClock(clk.Now)

	ctx := context.Background()

	// Plant a yellow profile with one clean window and two older alerts.
	if err := s.RecordSentinelSubmission(ctx, did, 1, "fp", clk.Now()); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.UpdateSentinelTier(ctx, did, TierYellow, 1, clk.Now()); err != nil {
		t.Fatalf("UpdateSentinelTier: %v", err)
	}
	if _, err := s.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierYellow, RuleName: "volume_spike",
		Summary: "old fire", MetricsJSON: "{}", ActionTaken: "logged",
		CreatedAt: clk.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("InsertSentinelAlert: %v", err)
	}
	if _, err := s.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierYellow, RuleName: relaystore.SentinelRuleTransactionalBypass,
		Summary: "old bypass", MetricsJSON: "{}", ActionTaken: "logged",
		CreatedAt: clk.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("InsertSentinelAlert: %v", err)
	}
	// Below the new_sender_velocity yellow threshold (>=5) so the window is
	// clean and de-escalation can fire — see the note in the de-escalation
	// test above.
	for i := 0; i < 3; i++ {
		if err := s.RecordSentinelSubmission(ctx, did, 1, "fp", clk.Now()); err != nil {
			t.Fatalf("submission %d: %v", i, err)
		}
	}

	// Advance past the window so rotation triggers green de-escalation.
	clk.Advance(6 * time.Minute)
	e.runTick(ctx)

	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.Tier != TierGreen {
		t.Fatalf("tier = %s, want green", p.Tier)
	}

	active, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{
		MemberDID:  did,
		ActiveOnly: true,
	})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(active) != 1 || active[0].RuleName != relaystore.SentinelRuleTransactionalBypass {
		t.Errorf("active alerts after recovery = %+v, want only the bypass alert", active)
	}
}

// TestRecipientDomainHookPopulatesTable confirms the per-recipient hook
// also bumps the recipient-domain counter for Phase 2 entropy.
func TestRecipientDomainHookPopulatesTable(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:rdomain-test-aaaaaaaaa"
	insertMember(t, s, did, "rdomain.example")

	e := New(s, Config{Enabled: true}, nil)
	ctx := context.Background()
	for _, addr := range []string{"a@gmail.com", "b@gmail.com", "c@yahoo.com"} {
		e.RecordRecipientAttempt(ctx, did, addr)
	}
	counts, err := s.ListSentinelWindowRecipientDomains(ctx, did)
	if err != nil {
		t.Fatalf("ListSentinelWindowRecipientDomains: %v", err)
	}
	if counts["gmail.com"] != 2 {
		t.Errorf("gmail.com count = %d, want 2", counts["gmail.com"])
	}
	if counts["yahoo.com"] != 1 {
		t.Errorf("yahoo.com count = %d, want 1", counts["yahoo.com"])
	}
}

func TestRecipientDomainExtraction(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"user@example.com", "example.com"},
		{"User@Example.COM", "example.com"},
		{"no-at-sign", ""},
		{"trailing@", ""},
		{"a+tag@gmail.com", "gmail.com"},
	}
	for _, c := range cases {
		if got := recipientDomain(c.in); got != c.want {
			t.Errorf("recipientDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
