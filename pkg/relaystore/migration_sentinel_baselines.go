// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// SentinelActiveWindowBaselines restarts learning once for models that mixed
// idle and active windows. Their aggregates cannot recover the active-only
// history. Live counters, tiers, overrides, and alert evidence remain intact;
// absolute abuse rules continue to evaluate while relative rules warm up.
// Schema v16 prevents an older binary from poisoning the model after cutover.
// Recovery failure rolls back and disables Sentinel, not the mail store.
var SentinelActiveWindowBaselines = DataMigration{
	Name:              "2026-09-21-sentinel-active-window-baselines",
	Description:       "Relearn Sentinel baselines and maturity from active windows only.",
	RequiredAtStartup: true,
	CountAffected: func(ctx context.Context, _ *Store, tx *sql.Tx) (int, error) {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM sentinel_profiles) +
			(SELECT COUNT(*) FROM sentinel_hourly_baselines)`).Scan(&count)
		return count, err
	},
	Apply: func(ctx context.Context, _ *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		// Audit each affected row without putting raw member identities in logs.
		rows, err := tx.QueryContext(ctx, `
			SELECT member_did, 'profile' FROM sentinel_profiles
			UNION ALL
			SELECT member_did, 'hour ' || hour_of_day FROM sentinel_hourly_baselines`)
		if err != nil {
			return 0, fmt.Errorf("list legacy Sentinel models: %w", err)
		}
		for rows.Next() {
			var did, detail string
			if err := rows.Scan(&did, &detail); err != nil {
				rows.Close()
				return 0, err
			}
			audit.Row(loghash.ForLog(did), "relearn", detail)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}

		profiles, err := tx.ExecContext(ctx, `UPDATE sentinel_profiles SET
			ema_hourly_volume = 0, ema_bounce_rate = 0, ema_complaint_rate = 0,
			ema_recipient_entropy = 0, ema_send_hour_entropy = 0, completed_windows = 0`)
		if err != nil {
			return 0, fmt.Errorf("reset legacy Sentinel profiles: %w", err)
		}
		hours, err := tx.ExecContext(ctx, `DELETE FROM sentinel_hourly_baselines`)
		if err != nil {
			return 0, fmt.Errorf("reset legacy Sentinel hourly baselines: %w", err)
		}
		n, err := profiles.RowsAffected()
		if err != nil {
			return 0, err
		}
		h, err := hours.RowsAffected()
		return int(n + h), err
	},
}

// SentinelBaselinesReady reports whether the active-window cutover committed.
// An absent receipt leaves Sentinel disabled and recovery pending for next boot.
func (s *Store) SentinelBaselinesReady(ctx context.Context) (bool, error) {
	var ready bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM data_migrations WHERE name = ?
	)`, SentinelActiveWindowBaselines.Name).Scan(&ready)
	return ready, err
}
