// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Sentinel stores sender profiles, window fingerprints, recipient
// attempts, alerts, and operator overrides. The inline SMTP,
// delivery, and feedback hooks write individual records quickly.
// The background tick handles aggregation and clears each window’s
// fingerprints. A daily cleanup expires recipient attempts.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SentinelProfile is the per-sender behavioural snapshot Sentinel
// maintains. The EMA fields are smoothed across completed windows; the
// window_* counters are incremented inline by hooks and reset by the
// tick when the window rotates.
type SentinelProfile struct {
	MemberDID           string
	EMAHourlyVolume     float64
	EMABounceRate       float64
	EMAComplaintRate    float64
	EMARecipientEntropy float64
	EMASendHourEntropy  float64
	WindowStart         time.Time
	WindowSends         int64
	WindowBounces       int64
	WindowComplaints    int64
	// WindowSuppressionBypasses counts transactional sends accepted for
	// delivery despite an unsubscribe suppression in the current window.
	WindowSuppressionBypasses int64
	WindowUniqueFingerprints  int64
	WindowTotalFingerprints   int64
	CompletedWindows          int64
	// CleanWindows tracks consecutive completed windows (with non-zero
	// sends) where no rules fired. Drives tier de-escalation —
	// reset to zero on every fire, incremented at rotation when the
	// window had at-least-one send and zero alerts.
	CleanWindows  int64
	Tier          string
	TierChangedAt time.Time
	FirstSeen     time.Time
	LastSeen      time.Time
	UpdatedAt     time.Time
}

// ErrSentinelProfileNotFound is returned by GetSentinelProfile when no
// row matches the requested DID. Callers should treat this as a
// not-yet-active sender rather than an error condition.
var ErrSentinelProfileNotFound = errors.New("sentinel profile not found")

const sentinelTierGreen = "green"

// SentinelRuleTransactionalBypass is an alert-only rule.
const SentinelRuleTransactionalBypass = "transactional_bypass"

func (s *Store) migrateSentinel() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_profiles (
			member_did                 TEXT PRIMARY KEY,
			ema_hourly_volume          REAL NOT NULL DEFAULT 0,
			ema_bounce_rate            REAL NOT NULL DEFAULT 0,
			ema_complaint_rate         REAL NOT NULL DEFAULT 0,
			ema_recipient_entropy      REAL NOT NULL DEFAULT 0,
			ema_send_hour_entropy      REAL NOT NULL DEFAULT 0,
			window_start               TEXT NOT NULL,
			window_sends               INTEGER NOT NULL DEFAULT 0,
			window_bounces             INTEGER NOT NULL DEFAULT 0,
			window_complaints          INTEGER NOT NULL DEFAULT 0,
			window_unique_fingerprints INTEGER NOT NULL DEFAULT 0,
			window_total_fingerprints  INTEGER NOT NULL DEFAULT 0,
			completed_windows          INTEGER NOT NULL DEFAULT 0,
			tier                       TEXT NOT NULL DEFAULT 'green',
			tier_changed_at            TEXT NOT NULL DEFAULT '',
			first_seen                 TEXT NOT NULL,
			last_seen                  TEXT NOT NULL,
			updated_at                 TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_sentinel_profiles_tier ON sentinel_profiles(tier);
		CREATE INDEX IF NOT EXISTS idx_sentinel_profiles_updated ON sentinel_profiles(updated_at);
	`); err != nil {
		return fmt.Errorf("create sentinel_profiles: %w", err)
	}

	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_window_fingerprints (
			member_did          TEXT NOT NULL,
			content_fingerprint TEXT NOT NULL,
			PRIMARY KEY (member_did, content_fingerprint)
		);
	`); err != nil {
		return fmt.Errorf("create sentinel_window_fingerprints: %w", err)
	}

	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_recipient_attempts (
			member_did      TEXT NOT NULL,
			recipient_hash  TEXT NOT NULL,
			bounced         INTEGER NOT NULL DEFAULT 0,
			first_attempted TEXT NOT NULL,
			PRIMARY KEY (member_did, recipient_hash)
		);
		CREATE INDEX IF NOT EXISTS idx_sentinel_recipient_attempts_member
			ON sentinel_recipient_attempts(member_did, first_attempted);
	`); err != nil {
		return fmt.Errorf("create sentinel_recipient_attempts: %w", err)
	}

	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_alerts (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			alert_tier      TEXT NOT NULL,
			rule_name       TEXT NOT NULL,
			summary         TEXT NOT NULL,
			metrics_json    TEXT NOT NULL,
			action_taken    TEXT NOT NULL,
			acknowledged    INTEGER NOT NULL DEFAULT 0,
			acknowledged_by TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL,
			resolved_at     TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_sentinel_alerts_member
			ON sentinel_alerts(member_did, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_sentinel_alerts_active
			ON sentinel_alerts(resolved_at) WHERE resolved_at = '';
	`); err != nil {
		return fmt.Errorf("create sentinel_alerts: %w", err)
	}

	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_overrides (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			override_type   TEXT NOT NULL,
			threshold_mult  REAL NOT NULL DEFAULT 1.0,
			reason          TEXT NOT NULL,
			created_by      TEXT NOT NULL,
			created_at      TEXT NOT NULL,
			expires_at      TEXT NOT NULL DEFAULT '',
			superseded_at   TEXT NOT NULL DEFAULT '',
			superseded_by   INTEGER
		);
		CREATE INDEX IF NOT EXISTS idx_sentinel_overrides_member
			ON sentinel_overrides(member_did) WHERE superseded_at = '';
	`); err != nil {
		return fmt.Errorf("create sentinel_overrides: %w", err)
	}

	// Per-window recipient-domain counters (entropy input) and
	// long-lived per-(member, hour-of-day) volume baselines (off_hours_burst).
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_window_recipient_domains (
			member_did TEXT NOT NULL,
			domain     TEXT NOT NULL,
			count      INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, domain)
		);
	`); err != nil {
		return fmt.Errorf("create sentinel_window_recipient_domains: %w", err)
	}
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS sentinel_hourly_baselines (
			member_did   TEXT NOT NULL,
			hour_of_day  INTEGER NOT NULL,
			ema_volume   REAL NOT NULL DEFAULT 0,
			observations INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, hour_of_day)
		);
	`); err != nil {
		return fmt.Errorf("create sentinel_hourly_baselines: %w", err)
	}

	// clean_windows column tracks consecutive completed windows with no
	// rule fires (and non-zero sends — see Sentinel decision doc §
	// "Orange auto-resolve feedback loop"). Drives tier de-escalation
	// at rotation. Added via ALTER guarded by pragma_table_info so
	// re-running migrate on an already-upgraded DB is a no-op.
	var hasCleanWindows int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sentinel_profiles') WHERE name = 'clean_windows'`).Scan(&hasCleanWindows)
	if hasCleanWindows == 0 {
		if _, err := s.db.Exec(`ALTER TABLE sentinel_profiles ADD COLUMN clean_windows INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add sentinel_profiles.clean_windows: %w", err)
		}
	}

	// window_suppression_bypasses feeds the transactional_bypass alarm. It
	// rotates with the other window counters, so it is added the same way as
	// clean_windows for existing databases.
	var hasSuppressionBypasses int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sentinel_profiles') WHERE name = 'window_suppression_bypasses'`).Scan(&hasSuppressionBypasses)
	if hasSuppressionBypasses == 0 {
		if _, err := s.db.Exec(`ALTER TABLE sentinel_profiles ADD COLUMN window_suppression_bypasses INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add sentinel_profiles.window_suppression_bypasses: %w", err)
		}
	}

	// Delivery columns on sentinel_alerts. New rows land
	// at delivery_status='pending'; the delivery loop transitions them
	// to 'delivered' on success or 'failed' once delivery_attempts hits
	// the per-engine ceiling (default 3). Mirrors the clean_windows
	// pattern — ALTER guarded by pragma_table_info so re-running
	// migrate on an already-upgraded DB is idempotent.
	for _, col := range []struct{ name, ddl string }{
		{"delivery_attempts", `ALTER TABLE sentinel_alerts ADD COLUMN delivery_attempts INTEGER NOT NULL DEFAULT 0`},
		{"last_delivery_error", `ALTER TABLE sentinel_alerts ADD COLUMN last_delivery_error TEXT NOT NULL DEFAULT ''`},
		{"delivery_status", `ALTER TABLE sentinel_alerts ADD COLUMN delivery_status TEXT NOT NULL DEFAULT 'pending'`},
	} {
		var present int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sentinel_alerts') WHERE name = ?`, col.name).Scan(&present)
		if present == 0 {
			if _, err := s.db.Exec(col.ddl); err != nil {
				return fmt.Errorf("add sentinel_alerts.%s: %w", col.name, err)
			}
		}
	}
	// Index the pending-delivery queue so the retry pass scan is O(rows
	// to retry) rather than O(total alerts). Partial index keeps the
	// btree tiny in steady state (most alerts are 'delivered').
	if _, err := s.db.Exec(`
		CREATE INDEX IF NOT EXISTS idx_sentinel_alerts_pending_delivery
			ON sentinel_alerts(delivery_status, created_at)
			WHERE delivery_status = 'pending'`); err != nil {
		return fmt.Errorf("create idx_sentinel_alerts_pending_delivery: %w", err)
	}

	// acknowledged_at records when an operator acknowledged an alert. Earlier
	// schema versions wrote only acknowledged (bool) + acknowledged_by
	// (operator); the current ack endpoint also records *when* so the
	// alerts UI can sort/filter on ack age. Same ALTER-guarded pattern
	// as the delivery columns so re-running migrate is idempotent.
	var hasAckAt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('sentinel_alerts') WHERE name = 'acknowledged_at'`).Scan(&hasAckAt)
	if hasAckAt == 0 {
		if _, err := s.db.Exec(`ALTER TABLE sentinel_alerts ADD COLUMN acknowledged_at TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add sentinel_alerts.acknowledged_at: %w", err)
		}
	}

	return nil
}

// RecordSentinelSubmission records attempted recipients for a batch with no bypasses.
func (s *Store) RecordSentinelSubmission(ctx context.Context, did string, recipients int, fingerprint string, now time.Time) error {
	return s.RecordSentinelSubmissionWithBypasses(ctx, did, recipients, 0, fingerprint, now)
}

// RecordSentinelSubmissionWithBypasses updates both counts in the same write
// so a window snapshot always includes the matching sends. It records the
// fingerprint separately.
func (s *Store) RecordSentinelSubmissionWithBypasses(ctx context.Context, did string, recipients, bypasses int, fingerprint string, now time.Time) error {
	if did == "" {
		return errors.New("sentinel: empty did")
	}
	if recipients <= 0 {
		recipients = 1
	}
	if err := s.upsertSentinelProfile(ctx, did, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_profiles
		SET window_sends = window_sends + ?,
		    window_suppression_bypasses = window_suppression_bypasses + ?,
		    window_total_fingerprints = window_total_fingerprints + 1,
		    last_seen = ?,
		    updated_at = ?
		WHERE member_did = ?`,
		recipients, bypasses, formatTime(now), formatTime(now), did); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("update window_sends: %w", err)
	}
	if fingerprint == "" {
		return nil
	}
	res, err := s.execMailForDeliverySender(ctx, did, `
		INSERT OR IGNORE INTO sentinel_window_fingerprints (member_did, content_fingerprint)
		VALUES (?, ?)`,
		did, fingerprint)
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return fmt.Errorf("insert fingerprint: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if _, err := s.db.ExecContext(ctx, `
			UPDATE sentinel_profiles
			SET window_unique_fingerprints = window_unique_fingerprints + 1
			WHERE member_did = ?`, did); err != nil {
			_ = s.recordIfBusy("update", err)
			return fmt.Errorf("incr unique fingerprints: %w", err)
		}
	}
	return nil
}

// RecordSentinelBounce increments the per-window bounce counter on the
// sender's profile and records the recipient attempt (for
// list_washing detection). Caller passes a recipient hash, not the raw
// address — PII at rest stays out of this table.
func (s *Store) RecordSentinelBounce(ctx context.Context, did, recipientHash string, now time.Time) error {
	if did == "" {
		return errors.New("sentinel: empty did")
	}
	if err := s.upsertSentinelProfile(ctx, did, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_profiles
		SET window_bounces = window_bounces + 1,
		    last_seen = ?,
		    updated_at = ?
		WHERE member_did = ?`,
		formatTime(now), formatTime(now), did); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("update window_bounces: %w", err)
	}
	if recipientHash != "" {
		if _, err := s.execMailForDeliverySender(ctx, did, `
			INSERT INTO sentinel_recipient_attempts (member_did, recipient_hash, bounced, first_attempted)
			VALUES (?, ?, 1, ?)
			ON CONFLICT(member_did, recipient_hash) DO UPDATE
			SET bounced = 1`,
			did, recipientHash, formatTime(now)); err != nil {
			_ = s.recordIfBusy("insert", err)
			return fmt.Errorf("upsert recipient attempt: %w", err)
		}
	}
	return nil
}

// RecordSentinelComplaint increments the per-window complaint counter on
// the sender's profile. Sentinel surfaces this through the
// complaint_surge rule.
func (s *Store) RecordSentinelComplaint(ctx context.Context, did string, now time.Time) error {
	if did == "" {
		return errors.New("sentinel: empty did")
	}
	if err := s.upsertSentinelProfile(ctx, did, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_profiles
		SET window_complaints = window_complaints + 1,
		    last_seen = ?,
		    updated_at = ?
		WHERE member_did = ?`,
		formatTime(now), formatTime(now), did); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("update window_complaints: %w", err)
	}
	return nil
}

// RecordSentinelRecipientAttempt records an attempt to send to a
// recipient (regardless of outcome). Used to populate the
// sentinel_recipient_attempts table for list_washing detection;
// the row carries bounced=0 until RecordSentinelBounce flips it.
//
// Inserts only — does not bump profile counters. Call sites should also
// call RecordSentinelSubmission to update the profile.
func (s *Store) RecordSentinelRecipientAttempt(ctx context.Context, did, recipientHash string, now time.Time) error {
	if did == "" || recipientHash == "" {
		return nil
	}
	if _, err := s.execMailForDeliverySender(ctx, did, `
		INSERT OR IGNORE INTO sentinel_recipient_attempts (member_did, recipient_hash, bounced, first_attempted)
		VALUES (?, ?, 0, ?)`,
		did, recipientHash, formatTime(now)); err != nil {
		_ = s.recordIfBusy("insert", err)
		return fmt.Errorf("record recipient attempt: %w", err)
	}
	return nil
}

// upsertSentinelProfile inserts a baseline row if none exists. Idempotent
// when the row is present (the ON CONFLICT clause is a no-op). Called
// from every Record* helper so hooks don't need to know whether the
// sender has a profile yet.
func (s *Store) upsertSentinelProfile(ctx context.Context, did string, now time.Time) error {
	_, err := s.execMailForDeliverySender(ctx, did, `
		INSERT INTO sentinel_profiles (member_did, window_start, first_seen, last_seen, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(member_did) DO NOTHING`,
		did, formatTime(now), formatTime(now), formatTime(now), formatTime(now))
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return fmt.Errorf("upsert sentinel profile: %w", err)
	}
	return nil
}

// GetSentinelProfile returns the profile row for a sender, or
// ErrSentinelProfileNotFound if no row exists yet (i.e. the sender has
// not generated any Sentinel-tracked events). The admin inspection
// endpoint surfaces this so operators can tell "no data yet" from "found
// a clean profile".
func (s *Store) GetSentinelProfile(ctx context.Context, did string) (*SentinelProfile, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT member_did, ema_hourly_volume, ema_bounce_rate, ema_complaint_rate,
		       ema_recipient_entropy, ema_send_hour_entropy,
		       window_start, window_sends, window_bounces, window_complaints,
		       window_suppression_bypasses,
		       window_unique_fingerprints, window_total_fingerprints,
		       completed_windows, clean_windows, tier, tier_changed_at,
		       first_seen, last_seen, updated_at
		FROM sentinel_profiles WHERE member_did = ?`, did)
	p := &SentinelProfile{}
	var windowStart, tierChangedAt, firstSeen, lastSeen, updatedAt string
	err := row.Scan(
		&p.MemberDID, &p.EMAHourlyVolume, &p.EMABounceRate, &p.EMAComplaintRate,
		&p.EMARecipientEntropy, &p.EMASendHourEntropy,
		&windowStart, &p.WindowSends, &p.WindowBounces, &p.WindowComplaints,
		&p.WindowSuppressionBypasses,
		&p.WindowUniqueFingerprints, &p.WindowTotalFingerprints,
		&p.CompletedWindows, &p.CleanWindows, &p.Tier, &tierChangedAt,
		&firstSeen, &lastSeen, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSentinelProfileNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get sentinel profile: %w", err)
	}
	p.WindowStart = parseTime(windowStart)
	p.TierChangedAt = parseTime(tierChangedAt)
	p.FirstSeen = parseTime(firstSeen)
	p.LastSeen = parseTime(lastSeen)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

// ListSentinelProfiles returns every profile row, oldest window_start
// first. The tick loop calls this once per cycle; we cap the slice at
// the active sender count which is small enough (low hundreds in steady
// state) that a full scan is cheaper than a streaming cursor.
func (s *Store) ListSentinelProfiles(ctx context.Context) ([]SentinelProfile, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT member_did, ema_hourly_volume, ema_bounce_rate, ema_complaint_rate,
		       ema_recipient_entropy, ema_send_hour_entropy,
		       window_start, window_sends, window_bounces, window_complaints,
		       window_suppression_bypasses,
		       window_unique_fingerprints, window_total_fingerprints,
		       completed_windows, clean_windows, tier, tier_changed_at,
		       first_seen, last_seen, updated_at
		FROM sentinel_profiles ORDER BY window_start ASC`)
	if err != nil {
		return nil, fmt.Errorf("list sentinel profiles: %w", err)
	}
	defer rows.Close()
	var out []SentinelProfile
	for rows.Next() {
		var p SentinelProfile
		var windowStart, tierChangedAt, firstSeen, lastSeen, updatedAt string
		if err := rows.Scan(
			&p.MemberDID, &p.EMAHourlyVolume, &p.EMABounceRate, &p.EMAComplaintRate,
			&p.EMARecipientEntropy, &p.EMASendHourEntropy,
			&windowStart, &p.WindowSends, &p.WindowBounces, &p.WindowComplaints,
			&p.WindowSuppressionBypasses,
			&p.WindowUniqueFingerprints, &p.WindowTotalFingerprints,
			&p.CompletedWindows, &p.CleanWindows, &p.Tier, &tierChangedAt,
			&firstSeen, &lastSeen, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan sentinel profile: %w", err)
		}
		p.WindowStart = parseTime(windowStart)
		p.TierChangedAt = parseTime(tierChangedAt)
		p.FirstSeen = parseTime(firstSeen)
		p.LastSeen = parseTime(lastSeen)
		p.UpdatedAt = parseTime(updatedAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

// RotatedSentinelWindow is the snapshot the engine passes to
// RotateSentinelWindow. Each field is the *new* value to persist after
// EMA computation; the store layer doesn't compute EMAs itself.
type RotatedSentinelWindow struct {
	MemberDID           string
	EMAHourlyVolume     float64
	EMABounceRate       float64
	EMAComplaintRate    float64
	EMARecipientEntropy float64
	EMASendHourEntropy  float64
	NewWindowStart      time.Time
	CompletedWindows    int64
	// CleanWindows is the post-rotation consecutive-clean-window count.
	// The engine increments this when the window had non-zero sends
	// and no rules fired; resets to zero otherwise.
	CleanWindows int64
	UpdatedAt    time.Time
	// ObservedSends, ObservedBounces and ObservedComplaints are the
	// window_sends, window_bounces and window_complaints values the
	// engine read when it decided to rotate (the snapshot the EMAs above
	// were computed from). Rotation subtracts them instead of writing
	// zero, so hook increments that land between that read and this
	// write carry into the new window rather than being lost.
	// Callers MUST pass the snapshot values;
	// leaving them zero carries the whole window forward.
	ObservedSends               int64
	ObservedBounces             int64
	ObservedComplaints          int64
	ObservedSuppressionBypasses int64
}

// RotateSentinelWindow persists post-rotation EMAs, subtracts the
// observed window_sends/bounces/complaints counts, and prunes the
// per-window fingerprint + recipient-domain sets for the sender. Runs
// in a single transaction so a crash between the EMA write and the
// counter update can't leave the profile in an inconsistent state.
//
// The rate counters are rotated by delta, not by an absolute reset:
// hooks increment them with autocommit UPDATEs while the engine is
// evaluating its snapshot, and an absolute reset would drop those
// events, under-counting the new window. The subtraction is clamped at
// zero so a stale or doubled snapshot can never drive a counter
// negative.
//
// The fingerprint counters are still reset to zero because they must
// stay consistent with sentinel_window_fingerprints, which has no
// per-row window marker and is pruned wholesale here; carrying
// window_unique_fingerprints forward without its set rows would
// double-count those fingerprints in the new window.
//
// CleanWindows is also persisted (engine decides
// whether to increment or reset based on rule fires + activity); the
// recipient-domain table is pruned alongside the fingerprint table.
func (s *Store) RotateSentinelWindow(ctx context.Context, r RotatedSentinelWindow) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rotate tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		UPDATE sentinel_profiles
		SET ema_hourly_volume = ?,
		    ema_bounce_rate = ?,
		    ema_complaint_rate = ?,
		    ema_recipient_entropy = ?,
		    ema_send_hour_entropy = ?,
		    window_start = ?,
		    window_sends = MAX(0, window_sends - ?),
		    window_bounces = MAX(0, window_bounces - ?),
		    window_complaints = MAX(0, window_complaints - ?),
		    window_suppression_bypasses = MAX(0, window_suppression_bypasses - ?),
		    window_unique_fingerprints = 0,
		    window_total_fingerprints = 0,
		    completed_windows = ?,
		    clean_windows = ?,
		    updated_at = ?
		WHERE member_did = ?`,
		r.EMAHourlyVolume, r.EMABounceRate, r.EMAComplaintRate,
		r.EMARecipientEntropy, r.EMASendHourEntropy,
		formatTime(r.NewWindowStart),
		r.ObservedSends, r.ObservedBounces, r.ObservedComplaints,
		r.ObservedSuppressionBypasses,
		r.CompletedWindows, r.CleanWindows,
		formatTime(r.UpdatedAt), r.MemberDID); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("rotate profile: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM sentinel_window_fingerprints WHERE member_did = ?`,
		r.MemberDID); err != nil {
		_ = s.recordIfBusy("exec", err)
		return fmt.Errorf("prune fingerprints: %w", err)
	}
	if err := s.pruneSentinelWindowRecipientDomains(ctx, tx, r.MemberDID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit rotate: %w", err)
	}
	return nil
}
