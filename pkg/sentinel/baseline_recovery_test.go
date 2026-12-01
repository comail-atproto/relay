// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestEngineCannotStartBeforeBaselineRecovery(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "relay.sqlite")
	s, err := relaystoretest.OpenPath(t, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM data_migrations WHERE name = '2026-09-21-sentinel-active-window-baselines'`); err != nil {
		t.Fatal(err)
	}
	for _, enforcing := range []bool{false, true} {
		e := New(s, Config{Enabled: true, EnforcementEnabled: enforcing}, nil)
		if e.Enabled() {
			t.Fatalf("engine started with legacy baselines (enforcement=%v)", enforcing)
		}
	}
	// A failed readiness query must not accidentally enable the engine either.
	s.Close()
	if e := New(s, Config{Enabled: true}, nil); e.Enabled() {
		t.Fatal("engine started without a readable recovery receipt")
	}
}

func TestLegacySentinelRecoveryBeforeEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name                string
		bounces, complaints int
		wantRule            string
		enforcing           bool
	}{
		{name: "normal campaign"},
		{name: "absolute bounce protection", bounces: 100, wantRule: "bounce_surge"},
		{name: "absolute complaint protection", complaints: 3, wantRule: "complaint_surge"},
		{name: "normal campaign with enforcement", enforcing: true},
		{name: "bounce enforcement during relearning", bounces: 100, wantRule: "bounce_surge", enforcing: true},
		{name: "complaint enforcement during relearning", complaints: 3, wantRule: "complaint_surge", enforcing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dsn := filepath.Join(t.TempDir(), "legacy.sqlite")
			s, err := relaystoretest.OpenPath(t, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			const did = "did:plc:legacy-sentinel-test"
			insertMember(t, s, did, "legacy.example")
			now := time.Date(2026, 9, 19, 7, 30, 0, 0, time.UTC)
			if err := s.RecordSentinelSubmission(ctx, did, 1, "", now); err != nil {
				t.Fatal(err)
			}
			if err := s.RotateSentinelWindow(ctx, relaystore.RotatedSentinelWindow{
				MemberDID: did, EMAHourlyVolume: 36.1, CompletedWindows: 100,
				NewWindowStart: now, UpdatedAt: now, ObservedSends: 1,
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSentinelHourlyBaseline(ctx, did, 7, 1.2); err != nil {
				t.Fatal(err)
			}
			if err := s.RecordSentinelSubmission(ctx, did, 483, "", now); err != nil {
				t.Fatal(err)
			}
			for range tc.bounces {
				if err := s.RecordSentinelBounce(ctx, did, "synthetic-hash", now); err != nil {
					t.Fatal(err)
				}
			}
			for range tc.complaints {
				if err := s.RecordSentinelComplaint(ctx, did, now); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			// Model a database that still needs Sentinel baseline recovery.
			db, err := sql.Open("sqlite", dsn)
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec(`DELETE FROM data_migrations WHERE name = '2026-09-21-sentinel-active-window-baselines'`)
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			s, err = relaystoretest.OpenPath(t, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			e := New(s, Config{Enabled: true, EnforcementEnabled: tc.enforcing}, nil)
			e.SetClock(func() time.Time { return now })
			e.runTick(ctx)
			alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
			if err != nil {
				t.Fatal(err)
			}
			found := tc.wantRule == ""
			for _, a := range alerts {
				if a.RuleName == "volume_spike" || a.RuleName == "off_hours_burst" {
					t.Errorf("false alert survived upgrade: %s", a.Summary)
				}
				if a.RuleName == tc.wantRule && a.AlertTier == TierRed {
					found = true
				}
			}
			if !found {
				t.Errorf("absolute protection %s did not fire red", tc.wantRule)
			}
			wantStatus := relaystore.StatusActive
			if tc.enforcing && tc.wantRule != "" {
				wantStatus = relaystore.StatusSuspended
			}
			member, err := s.GetMember(ctx, did)
			if err != nil || member == nil || member.Status != wantStatus {
				t.Fatalf("post-upgrade enforcement: member=%+v want=%s err=%v", member, wantStatus, err)
			}
			if tc.wantRule != "" {
				return
			}

			// Learn daily campaigns separated by idle windows, then verify that
			// normal traffic stays quiet after maturity and a real spike fires.
			for i := int64(1); i <= 48; i++ {
				now = now.Add(time.Hour)
				e.runTick(ctx)
				now = now.Add(23 * time.Hour)
				e.runTick(ctx)
				p, err := s.GetSentinelProfile(ctx, did)
				if err != nil {
					t.Fatal(err)
				}
				if p.CompletedWindows != i {
					t.Fatalf("maturity = %d, want %d active windows", p.CompletedWindows, i)
				}
				if err := s.RecordSentinelSubmission(ctx, did, 483, "", now); err != nil {
					t.Fatal(err)
				}
				e.runTick(ctx)
			}
			alerts, err = s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
			if err != nil {
				t.Fatal(err)
			}
			if len(alerts) != 0 {
				t.Fatalf("normal campaigns fired during/after relearning: %+v", alerts)
			}
			member, err = s.GetMember(ctx, did)
			if err != nil || member == nil || member.Status != relaystore.StatusActive {
				t.Fatalf("normal sender blocked during relearning: member=%+v err=%v", member, err)
			}
			if err := s.RecordSentinelSubmission(ctx, did, 6000, "", now); err != nil {
				t.Fatal(err)
			}
			e.runTick(ctx)
			if tc.enforcing {
				member, err = s.GetMember(ctx, did)
				if err != nil || member == nil || member.Status != relaystore.StatusSuspended {
					t.Fatalf("real spike not enforced after relearning: member=%+v err=%v", member, err)
				}
			}
			alerts, err = s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range alerts {
				if a.RuleName == "volume_spike" && a.AlertTier == TierRed {
					return
				}
			}
			t.Fatal("genuine volume spike did not fire after relearning")
		})
	}
}
