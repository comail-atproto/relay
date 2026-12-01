// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const legacySentinelDID = "did:plc:legacy-baselines"

func legacySentinelStore(t *testing.T) (*Store, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "legacy.sqlite")
	s := openSplitTestStore(t, dsn, nil, StoreOptions{})
	insertTestMemberWithDomain(t, s, legacySentinelDID, "legacy.example")
	now := time.Date(2026, 9, 19, 7, 0, 0, 0, time.UTC)
	ctx := t.Context()
	for _, err := range []error{
		s.RecordSentinelSubmission(ctx, legacySentinelDID, 483, "fingerprint", now),
		s.RecordSentinelBounce(ctx, legacySentinelDID, "recipient-hash", now),
		s.RecordSentinelComplaint(ctx, legacySentinelDID, now),
		s.RecordSentinelRecipientDomain(ctx, legacySentinelDID, "recipient.example"),
		s.UpdateSentinelHourlyBaseline(ctx, legacySentinelDID, 7, 1.2),
		s.UpdateSentinelHourlyBaseline(ctx, legacySentinelDID, 12, 2.5),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: legacySentinelDID, RuleName: "bounce_surge", AlertTier: "red", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertSentinelOverride(ctx, &SentinelOverride{
		MemberDID: legacySentinelDID, OverrideType: "threshold_mult", ThresholdMult: 2,
	}, "test", "operator", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE sentinel_profiles SET
		 ema_hourly_volume = 36.1, ema_bounce_rate = 0.01, ema_complaint_rate = 0.001,
		 ema_recipient_entropy = 0.5, ema_send_hour_entropy = 0.7,
		 completed_windows = 100, tier = 'red', clean_windows = 2;
		 DELETE FROM data_migrations WHERE name = '2026-09-21-sentinel-active-window-baselines';
		UPDATE schema_version SET binary_marker = '';`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.accountFixture().Exec(`UPDATE members SET status = 'suspended'`); err != nil {
		t.Fatal(err)
	}
	return s, dsn
}

// Snapshot the evidence tables separately from the model being relearned.
func sentinelEvidence(t *testing.T, s *Store) map[string][][]any {
	t.Helper()
	result := map[string][][]any{"members": dropFixtureRows(t, s.accountsDB, "SELECT * FROM members ORDER BY did")}
	for _, table := range []string{"sentinel_alerts", "sentinel_overrides",
		"sentinel_window_fingerprints", "sentinel_window_recipient_domains", "sentinel_recipient_attempts"} {
		rows, err := s.db.Query(`SELECT * FROM ` + table + ` ORDER BY 1, 2`)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for i := range values {
				pointers[i] = &values[i]
			}
			if err := rows.Scan(pointers...); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			result[table] = append(result[table], values)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
	}
	return result
}

func TestSentinelRecoveryStartupPreservesEvidenceAndRunsOnce(t *testing.T) {
	for _, env := range []string{"", "ATMOS_SKIP_DATA_MIGRATIONS",
		"ATMOS_SKIP_2026_09_21_SENTINEL_ACTIVE_WINDOW_BASELINES", "ATMOS_DATA_MIGRATION_DRY_RUN"} {
		t.Run(env, func(t *testing.T) {
			s, dsn := legacySentinelStore(t)
			before := sentinelEvidence(t, s)
			want, err := s.GetSentinelProfile(t.Context(), legacySentinelDID)
			if err != nil {
				t.Fatal(err)
			}
			want.EMAHourlyVolume, want.EMABounceRate, want.EMAComplaintRate = 0, 0, 0
			want.EMARecipientEntropy, want.EMASendHourEntropy, want.CompletedWindows = 0, 0, 0
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if env != "" {
				t.Setenv(env, "true")
			}
			s = openSplitTestStore(t, dsn, nil, StoreOptions{})
			defer s.Close()
			got, err := s.GetSentinelProfile(t.Context(), legacySentinelDID)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("recovered profile = %+v; want %+v", got, want)
			}
			if !reflect.DeepEqual(sentinelEvidence(t, s), before) {
				t.Fatal("recovery changed live abuse evidence or operator state")
			}
			hours, err := s.ListSentinelHourlyBaselines(t.Context(), legacySentinelDID)
			if err != nil || len(hours) != 0 {
				t.Fatalf("legacy hours = %+v, err=%v", hours, err)
			}
			var affected int
			var notes string
			if err := s.db.QueryRow(`SELECT affected_rows, notes FROM data_migrations WHERE name = ?`, SentinelActiveWindowBaselines.Name).Scan(&affected, &notes); err != nil {
				t.Fatal(err)
			}
			if affected != 3 || strings.Contains(notes, legacySentinelDID) {
				t.Fatalf("bad audit: affected=%d notes=%q", affected, notes)
			}
			if version, err := s.SchemaVersion(); err != nil || version != CurrentSchemaVersion {
				t.Fatalf("missing rollback boundary: version=%d err=%v", version, err)
			}

			// Restart after learning new data; the durable marker must prevent a reset.
			if _, err := s.db.Exec(`UPDATE sentinel_profiles SET ema_hourly_volume = 48.3, completed_windows = 1`); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSentinelHourlyBaseline(t.Context(), legacySentinelDID, 7, 48.3); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := openSplitTestStore(t, dsn, nil, StoreOptions{})
			defer reopened.Close()
			learned, err := reopened.GetSentinelProfile(t.Context(), legacySentinelDID)
			if err != nil {
				t.Fatal(err)
			}
			hour, err := reopened.GetSentinelHourlyBaseline(t.Context(), legacySentinelDID, 7)
			if err != nil {
				t.Fatal(err)
			}
			if learned.EMAHourlyVolume != 48.3 || learned.CompletedWindows != 1 || hour == nil || hour.EMAVolume != 48.3 || hour.Observations != 1 {
				t.Fatalf("restart erased learned data: profile=%+v hour=%+v", learned, hour)
			}
		})
	}
}

func TestSentinelRecoveryFailureIsAtomic(t *testing.T) {
	for _, mode := range []string{"row cap", "write failure", "receipt failure"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := legacySentinelStore(t)
			migration := SentinelActiveWindowBaselines
			if mode == "row cap" {
				migration.CountCap = 2
			} else if mode == "receipt failure" {
				if _, err := s.db.Exec(`CREATE TRIGGER fail_recovery_receipt BEFORE INSERT ON data_migrations
					WHEN NEW.name = '2026-09-21-sentinel-active-window-baselines'
					BEGIN SELECT RAISE(ABORT, 'test receipt failure'); END`); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := s.db.Exec(`CREATE TRIGGER fail_baseline_delete BEFORE DELETE ON sentinel_hourly_baselines BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.RunDataMigration(t.Context(), migration); err == nil {
				t.Fatal("expected migration failure")
			}
			p, err := s.GetSentinelProfile(t.Context(), legacySentinelDID)
			if err != nil {
				t.Fatal(err)
			}
			hours, err := s.ListSentinelHourlyBaselines(t.Context(), legacySentinelDID)
			if err != nil {
				t.Fatal(err)
			}
			if p.EMAHourlyVolume != 36.1 || p.CompletedWindows != 100 || len(hours) != 2 {
				t.Fatal("failed migration partially reset model")
			}
			var count int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, migration.Name).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("failed migration recorded success")
			}
		})
	}
}

func TestSentinelRecoveryFailureDoesNotBlockStoreStartup(t *testing.T) {
	s, dsn := legacySentinelStore(t)
	before := sentinelEvidence(t, s)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_baseline_delete BEFORE DELETE ON sentinel_hourly_baselines BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openSplitTestStore(t, dsn, nil, StoreOptions{})
	defer s.Close()
	if !reflect.DeepEqual(sentinelEvidence(t, s), before) {
		t.Fatal("failed recovery changed sender permissions or abuse evidence")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, SentinelActiveWindowBaselines.Name).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed recovery receipt: count=%d err=%v", count, err)
	}
	// A later, unrelated migration failure must still prevent startup.
	if _, err := s.db.Exec(`DELETE FROM data_migrations WHERE name = '2026-08-13-webhook-legacy-wildcard-delivery-scope';
		CREATE TRIGGER fail_other_receipt BEFORE INSERT ON data_migrations
		WHEN NEW.name = '2026-08-13-webhook-legacy-wildcard-delivery-scope'
		BEGIN SELECT RAISE(ABORT, 'ordinary migration failure'); END`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if broken, err := openRelayDatabase(dsn, nil, StoreOptions{}); err == nil {
		broken.Close()
		t.Fatal("ordinary migration failure was ignored")
	}
	// After repair, recovery is retried rather than marked complete on failure.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`DROP TRIGGER fail_baseline_delete; DROP TRIGGER fail_other_receipt`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	s = openSplitTestStore(t, dsn, nil, StoreOptions{})
	defer s.Close()
	p, err := s.GetSentinelProfile(t.Context(), legacySentinelDID)
	if err != nil || p.CompletedWindows != 0 {
		t.Fatalf("recovery not retried: profile=%+v err=%v", p, err)
	}
}
