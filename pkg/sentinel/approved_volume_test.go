// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func seedVolumeSender(t *testing.T, s *relaystore.Store, now, start time.Time, class, plan string, limit int, sends int, age time.Duration) string {
	t.Helper()
	ctx := t.Context()
	const did = "did:plc:approved-volume-test"
	if err := relaystoretest.InsertMember(ctx, s, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: class, Plan: plan,
		HourlyLimit: limit, DailyLimit: 2500, CreatedAt: now.Add(-age), UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmission(ctx, did, 1, "", start); err != nil {
		t.Fatal(err)
	}
	if err := s.RotateSentinelWindow(ctx, relaystore.RotatedSentinelWindow{
		MemberDID: did, EMAHourlyVolume: 36.1, CompletedWindows: 100,
		NewWindowStart: start, UpdatedAt: start, ObservedSends: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSentinelHourlyBaseline(ctx, did, now.UTC().Hour(), 1.2); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmission(ctx, did, sends, "", start); err != nil {
		t.Fatal(err)
	}
	return did
}

func TestApprovedVolumePolicy(t *testing.T) {
	for _, tc := range []struct {
		name, class, plan, wantRule   string
		limit, bounces, complaints    int
		sends                         int
		crossHour, newSender, founder bool
	}{
		{name: "approved campaign", class: "enterprise", limit: 500, sends: 483},
		{name: "approved forum burst", class: "enterprise", limit: 1000, sends: 340},
		{name: "approved hourly ceiling", class: "enterprise", limit: 500, sends: 500},
		{name: "approved across UTC boundary", class: "enterprise", limit: 500, sends: 1000, crossHour: true},
		{name: "paid approved sender", class: "enterprise", plan: "agency", limit: 500, sends: 483},
		{name: "approved founder allowance", class: "enterprise", limit: 50, sends: 100, founder: true},
		{name: "approved new sender", class: "enterprise", limit: 500, sends: 100, newSender: true},
		{name: "standard sender", class: "standard", limit: 500, sends: 483, wantRule: "volume_spike"},
		{name: "paid standard sender", class: "standard", plan: "agency", limit: 500, sends: 483, wantRule: "volume_spike"},
		{name: "missing approval", limit: 500, sends: 483, wantRule: "volume_spike"},
		{name: "missing allowance", class: "enterprise", sends: 483, wantRule: "volume_spike"},
		{name: "invalid allowance", class: "enterprise", limit: -500, sends: 483, wantRule: "volume_spike"},
		{name: "over approved ceiling", class: "enterprise", limit: 500, sends: 501, wantRule: "volume_spike"},
		{name: "over ceiling across UTC boundary", class: "enterprise", limit: 500, sends: 1001, crossHour: true, wantRule: "volume_spike"},
		{name: "approved bounce abuse", class: "enterprise", limit: 500, sends: 483, bounces: 100, wantRule: "bounce_surge"},
		{name: "approved complaint abuse", class: "enterprise", limit: 500, sends: 483, complaints: 3, wantRule: "complaint_surge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := setupStore(t)
			now := time.Date(2026, 10, 22, 7, 30, 0, 0, time.UTC)
			start := now.Add(-15 * time.Minute)
			if tc.crossHour {
				start = now.Add(-45 * time.Minute)
			}
			age := 30 * 24 * time.Hour
			if tc.newSender {
				age = 12 * time.Hour
			}
			did := seedVolumeSender(t, s, now, start, tc.class, tc.plan, tc.limit, tc.sends, age)
			ctx := t.Context()
			if tc.founder {
				if _, err := relaystoretest.SetFoundingMember(ctx, s, did); err != nil {
					t.Fatal(err)
				}
			}
			for range tc.bounces {
				if err := s.RecordSentinelBounce(ctx, did, "synthetic-recipient", now); err != nil {
					t.Fatal(err)
				}
			}
			for range tc.complaints {
				if err := s.RecordSentinelComplaint(ctx, did, now); err != nil {
					t.Fatal(err)
				}
			}
			e := New(s, Config{Enabled: true, EnforcementEnabled: true}, nil)
			e.SetClock(func() time.Time { return now })
			e.runTick(ctx)
			alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
			if err != nil {
				t.Fatal(err)
			}
			found := tc.wantRule == ""
			for _, a := range alerts {
				if a.RuleName == tc.wantRule && a.AlertTier == TierRed {
					found = true
				}
				if tc.wantRule != "volume_spike" && (a.RuleName == "volume_spike" || a.RuleName == "off_hours_burst" || a.RuleName == "new_sender_velocity") {
					t.Errorf("approved traffic triggered %s: %s", a.RuleName, a.Summary)
				}
			}
			if !found || (tc.wantRule == "" && len(alerts) != 0) {
				t.Fatalf("alerts = %+v, want red %q only when specified", alerts, tc.wantRule)
			}
			wantStatus := relaystore.StatusActive
			if tc.wantRule != "" {
				wantStatus = relaystore.StatusSuspended
			}
			member, err := s.GetMember(ctx, did)
			if err != nil || member == nil || member.Status != wantStatus {
				t.Fatalf("member = %+v, err = %v; want %s", member, err, wantStatus)
			}
		})
	}
}

func TestApprovedVolumeSurvivesRestartAndPlanChanges(t *testing.T) {
	ctx := t.Context()
	dsn := filepath.Join(t.TempDir(), "relay.sqlite")
	s, err := relaystoretest.OpenPath(t, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Date(2026, 10, 22, 7, 30, 0, 0, time.UTC)
	did := seedVolumeSender(t, s, now, now.Add(-15*time.Minute), "enterprise", "self-host", 500, 483, 30*24*time.Hour)
	for _, plan := range []string{"self-host", "agency", "self-host"} {
		if err := relaystoretest.UpdateMemberPlan(ctx, s, did, plan); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s, err = relaystoretest.OpenPath(t, dsn)
		if err != nil {
			t.Fatal(err)
		}
		e := New(s, Config{Enabled: true, EnforcementEnabled: true}, nil)
		e.SetClock(func() time.Time { return now })
		e.runTick(ctx)
		p, err := s.GetSentinelProfile(ctx, did)
		if err != nil || p.Tier != TierGreen || p.CompletedWindows != 100 || p.EMAHourlyVolume != 36.1 {
			t.Fatalf("restart/plan %s changed mature profile: %+v, %v", plan, p, err)
		}
	}
	e := New(s, Config{Enabled: true, EnforcementEnabled: true}, nil)
	e.SetClock(func() time.Time { return now })
	if _, err := relaystoretest.SetMemberAccountClassAudited(ctx, s, did, "standard", "operator", "test", "revoke approval"); err != nil {
		t.Fatal(err)
	}
	e.runTick(ctx)
	member, err := s.GetMember(ctx, did)
	if err != nil || member == nil || member.Status != relaystore.StatusSuspended {
		t.Fatalf("revocation did not restore volume enforcement: %+v, %v", member, err)
	}
}

func TestApprovedVolumeRetainsOtherDetections(t *testing.T) {
	s := setupStore(t)
	now := time.Date(2026, 10, 22, 7, 30, 0, 0, time.UTC)
	did := seedVolumeSender(t, s, now, now.Add(-15*time.Minute), "enterprise", "self-host", 500, 483, 30*24*time.Hour)
	e := New(s, Config{Enabled: true}, nil)
	p, err := s.GetSentinelProfile(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := e.buildRuleContext(t.Context(), *p, now)
	if err != nil {
		t.Fatal(err)
	}
	rc.Profile.WindowTotalFingerprints = 483
	rc.Profile.WindowUniqueFingerprints = 1
	rc.Profile.EMARecipientEntropy = 3
	rc.ListWashingUniqueAttempts = 100
	rc.ListWashingUniqueBounces = 80
	fires := EvaluateAll(rc)
	for _, rule := range []string{"content_duplication", "recipient_concentration", "list_washing"} {
		found := false
		for _, fire := range fires {
			if fire.RuleName == rule && fire.Tier == TierRed {
				found = true
			}
		}
		if !found {
			t.Errorf("approved sender lost %s protection: %+v", rule, fires)
		}
	}
}

func TestApprovedVolumeReloadsLimit(t *testing.T) {
	s := setupStore(t)
	ctx := t.Context()
	now := time.Date(2026, 10, 22, 7, 30, 0, 0, time.UTC)
	did := seedVolumeSender(t, s, now, now.Add(-15*time.Minute), "enterprise", "self-host", 500, 483, 30*24*time.Hour)
	e := New(s, Config{Enabled: true, EnforcementEnabled: true}, nil)
	e.SetClock(func() time.Time { return now })
	e.runTick(ctx)
	if err := relaystoretest.SetMemberLimits(ctx, s, did, 400, 2500); err != nil {
		t.Fatal(err)
	}
	e.runTick(ctx)
	member, err := s.GetMember(ctx, did)
	if err != nil || member == nil || member.Status != relaystore.StatusSuspended {
		t.Fatalf("lowered allowance did not restore volume enforcement: %+v, %v", member, err)
	}
}
