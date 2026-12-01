// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Sentinel store helpers: per-window recipient-domain counters,
// long-lived per-hour-of-day baselines, alert persistence with dedup,
// and operator-override reads. The schema lives in sentinel.go's
// migrateSentinel; this file is just the query/insert surface.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SentinelAlert is one row in sentinel_alerts and is surfaced to operators via
// the admin /admin/sentinel/alerts endpoint. Tier transitions, rather than the
// alert row itself, drive enforcement decisions.
type SentinelAlert struct {
	ID             int64
	MemberDID      string
	AlertTier      string
	RuleName       string
	Summary        string
	MetricsJSON    string
	ActionTaken    string
	Acknowledged   bool
	AcknowledgedBy string
	// AcknowledgedAt is the timestamp the ack endpoint stamped. Zero
	// when the row has never been acknowledged. Older rows predate this column;
	// older rows backfill to zero.
	AcknowledgedAt time.Time
	CreatedAt      time.Time
	ResolvedAt     time.Time

	// Alert-delivery state. The configured alerter writes
	// to these columns as it attempts (and retries) outbound delivery;
	// the admin /admin/sentinel/alerts endpoint surfaces them so an
	// operator can see "alert fired but never reached the room."
	DeliveryStatus    string
	DeliveryAttempts  int64
	LastDeliveryError string
}

// Delivery-status values recognised by Sentinel alert delivery
// alerter. Exposed as package constants so callers (engine + admin
// handler + tests) can reference them by name rather than scattering
// magic strings.
const (
	SentinelDeliveryPending   = "pending"
	SentinelDeliveryDelivered = "delivered"
	SentinelDeliveryFailed    = "failed"
	SentinelDeliveryReviewed  = "reviewed"
)

// SentinelOverride is an active (non-superseded, non-expired) operator
// override. Admin endpoints write these rows and rule evaluation consumes
// them as allowlists or per-sender threshold multipliers.
type SentinelOverride struct {
	ID            int64
	MemberDID     string
	OverrideType  string
	ThresholdMult float64
	Reason        string
	CreatedBy     string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// SentinelHourlyBaseline is one (member, hour-of-day) row. Used by the
// off_hours_burst rule — compare the current window's volume against
// this hour's EMA baseline.
type SentinelHourlyBaseline struct {
	HourOfDay    int
	EMAVolume    float64
	Observations int64
}

// RecordSentinelRecipientDomain bumps the per-window count for the
// (member, recipient-domain) pair. Called from the submission hook
// once per unique recipient domain in a batch. Pruned at window
// rotation.
func (s *Store) RecordSentinelRecipientDomain(ctx context.Context, did, domain string) error {
	if did == "" || domain == "" {
		return nil
	}
	if _, err := s.execMailForDeliverySender(ctx, did, `
		INSERT INTO sentinel_window_recipient_domains (member_did, domain, count)
		VALUES (?, ?, 1)
		ON CONFLICT(member_did, domain) DO UPDATE SET count = count + 1`,
		did, domain); err != nil {
		_ = s.recordIfBusy("insert", err)
		return fmt.Errorf("upsert recipient domain count: %w", err)
	}
	return nil
}

// ListSentinelWindowRecipientDomains returns the (domain → count) map
// for a member's current window. Used at rotation to compute Shannon
// entropy. Result is ordered by domain for deterministic iteration in
// tests.
func (s *Store) ListSentinelWindowRecipientDomains(ctx context.Context, did string) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT domain, count FROM sentinel_window_recipient_domains
		WHERE member_did = ? ORDER BY domain`, did)
	if err != nil {
		return nil, fmt.Errorf("list recipient domains: %w", err)
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var domain string
		var count int64
		if err := rows.Scan(&domain, &count); err != nil {
			return nil, fmt.Errorf("scan recipient domain: %w", err)
		}
		out[domain] = count
	}
	return out, rows.Err()
}

// pruneSentinelWindowRecipientDomains deletes a member's per-window
// recipient-domain counters. Called from the engine's rotation
// transaction. Exposed package-internal via the store method below.
func (s *Store) pruneSentinelWindowRecipientDomains(ctx context.Context, tx *sql.Tx, did string) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM sentinel_window_recipient_domains WHERE member_did = ?`, did); err != nil {
		_ = s.recordIfBusy("exec", err)
		return fmt.Errorf("prune recipient domains: %w", err)
	}
	return nil
}

// UpdateSentinelHourlyBaseline upserts the EMA volume for one
// (member, hour-of-day) row. Called at window rotation with the
// just-completed window's send count and the alpha to apply.
func (s *Store) UpdateSentinelHourlyBaseline(ctx context.Context, did string, hourOfDay int, newEMA float64) error {
	if did == "" || hourOfDay < 0 || hourOfDay > 23 {
		return errors.New("invalid hourly baseline args")
	}
	if _, err := s.execMailForDeliverySender(ctx, did, `
		INSERT INTO sentinel_hourly_baselines (member_did, hour_of_day, ema_volume, observations)
		VALUES (?, ?, ?, 1)
		ON CONFLICT(member_did, hour_of_day) DO UPDATE
		SET ema_volume = excluded.ema_volume, observations = observations + 1`,
		did, hourOfDay, newEMA); err != nil {
		_ = s.recordIfBusy("upsert", err)
		return fmt.Errorf("upsert hourly baseline: %w", err)
	}
	return nil
}

// GetSentinelHourlyBaseline returns the baseline for one (member, hour)
// pair, or (0, 0, nil) when no row exists (sender has never sent during
// this hour-of-day before). Callers treat the zero case as "no baseline
// yet" — typically skipping the rule.
func (s *Store) GetSentinelHourlyBaseline(ctx context.Context, did string, hourOfDay int) (*SentinelHourlyBaseline, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT hour_of_day, ema_volume, observations
		FROM sentinel_hourly_baselines
		WHERE member_did = ? AND hour_of_day = ?`,
		did, hourOfDay)
	b := &SentinelHourlyBaseline{}
	err := row.Scan(&b.HourOfDay, &b.EMAVolume, &b.Observations)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get hourly baseline: %w", err)
	}
	return b, nil
}

// ListSentinelHourlyBaselines returns every (hour → baseline) row for
// a member, ordered by hour. Used to compute send-hour entropy for the
// recipient/send-hour-entropy axis.
func (s *Store) ListSentinelHourlyBaselines(ctx context.Context, did string) ([]SentinelHourlyBaseline, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT hour_of_day, ema_volume, observations
		FROM sentinel_hourly_baselines
		WHERE member_did = ? ORDER BY hour_of_day`, did)
	if err != nil {
		return nil, fmt.Errorf("list hourly baselines: %w", err)
	}
	defer rows.Close()
	var out []SentinelHourlyBaseline
	for rows.Next() {
		var b SentinelHourlyBaseline
		if err := rows.Scan(&b.HourOfDay, &b.EMAVolume, &b.Observations); err != nil {
			return nil, fmt.Errorf("scan hourly baseline: %w", err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetActiveSentinelOverrides returns the operator overrides currently
// in effect for a sender — non-superseded, non-expired. Used during
// rule evaluation to apply per-sender threshold multipliers.
func (s *Store) GetActiveSentinelOverrides(ctx context.Context, did string, now time.Time) ([]SentinelOverride, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, member_did, override_type, threshold_mult, reason, created_by, created_at, expires_at
		FROM sentinel_overrides
		WHERE member_did = ?
		  AND superseded_at = ''
		  AND (expires_at = '' OR expires_at > ?)`,
		did, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("list active overrides: %w", err)
	}
	defer rows.Close()
	var out []SentinelOverride
	for rows.Next() {
		var o SentinelOverride
		var createdAt, expiresAt string
		if err := rows.Scan(&o.ID, &o.MemberDID, &o.OverrideType, &o.ThresholdMult,
			&o.Reason, &o.CreatedBy, &createdAt, &expiresAt); err != nil {
			return nil, fmt.Errorf("scan override: %w", err)
		}
		o.CreatedAt = parseTime(createdAt)
		o.ExpiresAt = parseTime(expiresAt)
		out = append(out, o)
	}
	return out, rows.Err()
}

// InsertSentinelAlert persists one alert. Returns the new ID. Caller
// is expected to have already deduplicated against recent alerts for
// the same (did, rule_name) — see HasRecentSentinelAlert.
//
// Delivery columns default to the 'pending' state — the webhook
// alerter's delivery loop will pick the row up on the next pass.
func (s *Store) InsertSentinelAlert(ctx context.Context, a *SentinelAlert) (int64, error) {
	if a.MemberDID == "" || a.RuleName == "" || a.AlertTier == "" {
		return 0, errors.New("sentinel alert: missing required fields")
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	res, err := s.execMailForDeliverySender(ctx, a.MemberDID, `
		INSERT INTO sentinel_alerts
		    (member_did, alert_tier, rule_name, summary, metrics_json, action_taken,
		     acknowledged, acknowledged_by, created_at, resolved_at,
		     delivery_attempts, last_delivery_error, delivery_status)
		VALUES (?, ?, ?, ?, ?, ?, 0, '', ?, '', 0, '', ?)`,
		a.MemberDID, a.AlertTier, a.RuleName, a.Summary, a.MetricsJSON, a.ActionTaken,
		formatTime(a.CreatedAt), SentinelDeliveryPending)
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return 0, fmt.Errorf("insert sentinel alert: %w", err)
	}
	id, _ := res.LastInsertId()
	a.ID = id
	a.DeliveryStatus = SentinelDeliveryPending
	return id, nil
}

// HasRecentSentinelAlert reports whether an alert with the same
// (member, rule, tier) was inserted within `window` of `now` and is
// still active (resolved_at empty). Used by the dedup gate before
// inserting; same rule + sender + tier inside the dedup window is a
// no-op.
//
// The "tier" axis is intentional — escalation from yellow→orange is
// still allowed through the dedup window because the tier differs.
func (s *Store) HasRecentSentinelAlert(ctx context.Context, did, ruleName, tier string, now time.Time, window time.Duration) (bool, error) {
	cutoff := formatTime(now.Add(-window))
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sentinel_alerts
		WHERE member_did = ? AND rule_name = ? AND alert_tier = ?
		  AND created_at >= ?
		  AND resolved_at = ''`,
		did, ruleName, tier, cutoff).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("recent sentinel alert check: %w", err)
	}
	return n > 0, nil
}

// ListSentinelAlerts returns alerts matching the filter, newest first.
// Limit is capped at 500 to bound the admin UI's memory footprint.
func (s *Store) ListSentinelAlerts(ctx context.Context, filter SentinelAlertFilter) ([]SentinelAlert, error) {
	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Limit > 500 {
		filter.Limit = 500
	}
	conds := []string{"1=1"}
	var args []any
	if filter.MemberDID != "" {
		conds = append(conds, "member_did = ?")
		args = append(args, filter.MemberDID)
	}
	if filter.Tier != "" {
		conds = append(conds, "alert_tier = ?")
		args = append(args, filter.Tier)
	}
	if filter.RuleName != "" {
		conds = append(conds, "rule_name = ?")
		args = append(args, filter.RuleName)
	}
	// Status takes precedence over the older ActiveOnly bool. Anything
	// else (including "") falls through to ActiveOnly's behaviour so
	// existing JSON consumers don't shift.
	switch filter.Status {
	case SentinelAlertStatusActive:
		conds = append(conds, "resolved_at = '' AND acknowledged = 0")
	case SentinelAlertStatusAcked:
		conds = append(conds, "acknowledged = 1")
	case SentinelAlertStatusResolved:
		conds = append(conds, "resolved_at <> ''")
	default:
		if filter.ActiveOnly {
			conds = append(conds, "resolved_at = ''")
		}
	}
	if !filter.Since.IsZero() {
		conds = append(conds, "created_at >= ?")
		args = append(args, formatTime(filter.Since))
	}
	// Keyset cursor for ORDER BY created_at DESC, id DESC: only rows strictly
	// older than (CursorTime, CursorID). The id tie-break is mandatory —
	// created_at is not unique (chainlink #1316).
	if filter.HasCursor {
		conds = append(conds, "(created_at < ? OR (created_at = ? AND id < ?))")
		ct := formatTime(filter.CursorTime)
		args = append(args, ct, ct, filter.CursorID)
	}
	query := `SELECT id, member_did, alert_tier, rule_name, summary, metrics_json, action_taken,
	                 acknowledged, acknowledged_by, acknowledged_at, created_at, resolved_at,
	                 delivery_attempts, last_delivery_error, delivery_status
	          FROM sentinel_alerts
	          WHERE ` + strings.Join(conds, " AND ") + `
	          ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, filter.Limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list sentinel alerts: %w", err)
	}
	defer rows.Close()
	var out []SentinelAlert
	for rows.Next() {
		var a SentinelAlert
		var createdAt, resolvedAt, acknowledgedAt string
		var ack int
		if err := rows.Scan(&a.ID, &a.MemberDID, &a.AlertTier, &a.RuleName,
			&a.Summary, &a.MetricsJSON, &a.ActionTaken,
			&ack, &a.AcknowledgedBy, &acknowledgedAt, &createdAt, &resolvedAt,
			&a.DeliveryAttempts, &a.LastDeliveryError, &a.DeliveryStatus); err != nil {
			return nil, fmt.Errorf("scan sentinel alert: %w", err)
		}
		a.Acknowledged = ack != 0
		a.AcknowledgedAt = parseTime(acknowledgedAt)
		a.CreatedAt = parseTime(createdAt)
		a.ResolvedAt = parseTime(resolvedAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListPendingSentinelAlerts returns alerts whose delivery_status is
// still 'pending' (i.e. the alerter has not yet successfully posted to
// the webhook). Ordered oldest first so the retry loop is FIFO — the
// alert that has been waiting longest gets the next attempt slot.
// Limit caps the per-pass scan; the loop calls back until the page
// is empty or the per-tick deadline fires.
//
// The partial index idx_sentinel_alerts_pending_delivery (created in
// migrateSentinel) keeps this lookup O(rows actually pending) even
// once the alerts table grows.
func (s *Store) ListPendingSentinelAlerts(ctx context.Context, limit int) ([]SentinelAlert, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, member_did, alert_tier, rule_name, summary, metrics_json, action_taken,
		       acknowledged, acknowledged_by, created_at, resolved_at,
		       delivery_attempts, last_delivery_error, delivery_status
		FROM sentinel_alerts
		WHERE delivery_status = ?
		  AND NOT EXISTS (SELECT 1 FROM sentinel_alert_reviews r WHERE r.alert_id = sentinel_alerts.id)
		ORDER BY created_at ASC
		LIMIT ?`, SentinelDeliveryPending, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending sentinel alerts: %w", err)
	}
	defer rows.Close()
	var out []SentinelAlert
	for rows.Next() {
		var a SentinelAlert
		var createdAt, resolvedAt string
		var ack int
		if err := rows.Scan(&a.ID, &a.MemberDID, &a.AlertTier, &a.RuleName,
			&a.Summary, &a.MetricsJSON, &a.ActionTaken,
			&ack, &a.AcknowledgedBy, &createdAt, &resolvedAt,
			&a.DeliveryAttempts, &a.LastDeliveryError, &a.DeliveryStatus); err != nil {
			return nil, fmt.Errorf("scan pending sentinel alert: %w", err)
		}
		a.Acknowledged = ack != 0
		a.CreatedAt = parseTime(createdAt)
		a.ResolvedAt = parseTime(resolvedAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateSentinelAlertDeliveryStatus persists the outcome of one
// delivery attempt against a row in sentinel_alerts. Callers pass the
// new attempts count, the new status (one of SentinelDeliveryPending /
// SentinelDeliveryDelivered / SentinelDeliveryFailed), and the most
// recent error string (empty for success). Errors that exceed the
// SQLite TEXT comfort zone are truncated to 512 bytes to bound row
// size — the full body still appears in the relay log.
func (s *Store) UpdateSentinelAlertDeliveryStatus(ctx context.Context, id int64, status string, attempts int64, lastErr string) error {
	if id <= 0 {
		return errors.New("sentinel alert delivery: missing id")
	}
	switch status {
	case SentinelDeliveryPending, SentinelDeliveryDelivered, SentinelDeliveryFailed:
	default:
		return fmt.Errorf("sentinel alert delivery: invalid status %q", status)
	}
	const maxErr = 512
	if len(lastErr) > maxErr {
		lastErr = lastErr[:maxErr]
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_alerts
		SET delivery_status = ?, delivery_attempts = ?, last_delivery_error = ?
		WHERE id = ?`, status, attempts, lastErr, id); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("update sentinel alert delivery: %w", err)
	}
	return nil
}

// SentinelAlertFilter narrows ListSentinelAlerts. Zero-value filter
// returns the most recent 50 alerts across all members + tiers.
type SentinelAlertFilter struct {
	MemberDID  string
	Tier       string
	RuleName   string
	ActiveOnly bool
	Limit      int
	// Status is an explicit lifecycle filter — one of "active",
	// "acked", "resolved", or "" (any). When set, supersedes
	// ActiveOnly so callers can drill into the acked / resolved
	// buckets the dashboard wants to surface. Unknown values are
	// treated as "" (any).
	Status string
	// Since constrains created_at to >= this timestamp when non-zero.
	// Used by the alerts UI's "show alerts from the last N hours"
	// quick-filters.
	Since time.Time
	// HasCursor + CursorTime + CursorID position the keyset on
	// (created_at DESC, id DESC). When HasCursor is false the query starts
	// from the newest row (chainlink #1316).
	HasCursor  bool
	CursorTime time.Time
	CursorID   int64
}

// CountActiveSentinelAlerts returns unresolved, unacknowledged alerts for the
// dashboard attention summary. It uses the same lifecycle predicate as
// ListSentinelAlerts(StatusActive), without a recent-activity cutoff.
func (s *Store) CountActiveSentinelAlerts(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sentinel_alerts
		WHERE resolved_at = '' AND acknowledged = 0`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count active sentinel alerts: %w", err)
	}
	return count, nil
}

// SentinelAlertStatus values recognised by SentinelAlertFilter.Status.
// Exposed as constants so admin handlers + dashboards stay aligned on
// the lifecycle vocabulary.
const (
	SentinelAlertStatusActive   = "active"
	SentinelAlertStatusAcked    = "acked"
	SentinelAlertStatusResolved = "resolved"
)

// ResolveAllActiveSentinelAlertsForMember marks every active alert for
// a member as resolved. Called when the engine de-escalates a sender
// all the way to green — at that point any lingering alert rows
// describe behaviour the engine no longer considers anomalous, so they
// should clear from the admin alert list.
//
// Returns the number of rows touched.
func (s *Store) ResolveAllActiveSentinelAlertsForMember(ctx context.Context, did string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_alerts SET resolved_at = ?
		WHERE member_did = ? AND resolved_at = ''`,
		formatTime(now), did)
	if err != nil {
		_ = s.recordIfBusy("update", err)
		return 0, fmt.Errorf("resolve all sentinel alerts: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ResolveSentinelAlertsForMember marks all active alerts for a member
// + rule as resolved. Called when a previously-fired rule stops firing
// (so its alerts auto-clear at de-escalation). Returns the number of
// rows touched.
func (s *Store) ResolveSentinelAlertsForMember(ctx context.Context, did, ruleName string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_alerts SET resolved_at = ?
		WHERE member_did = ? AND rule_name = ? AND resolved_at = ''`,
		formatTime(now), did, ruleName)
	if err != nil {
		_ = s.recordIfBusy("update", err)
		return 0, fmt.Errorf("resolve sentinel alerts: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CountActiveSentinelAlertsForMemberSince reports the number of
// currently-active alerts created for a member at or after the given
// time. Used at rotation to decide whether the just-completed window
// produced any fires (clean_windows increment vs reset).
func (s *Store) CountActiveSentinelAlertsForMemberSince(ctx context.Context, did string, since time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sentinel_alerts
		WHERE member_did = ? AND resolved_at = '' AND created_at >= ?`,
		did, formatTime(since)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count active sentinel alerts: %w", err)
	}
	return n, nil
}

// SentinelRecipientAttemptStats is the (unique attempted, unique
// bounced) pair the list_washing rule consumes. Computed over a
// rolling lookback (typically 24h) of sentinel_recipient_attempts.
type SentinelRecipientAttemptStats struct {
	UniqueAttempted int64
	UniqueBounced   int64
}

// ListSentinelRecipientAttemptStats aggregates the recipient-attempt
// table for one member over the given lookback. Returns the pair the
// list_washing rule needs without exposing the underlying rows.
func (s *Store) ListSentinelRecipientAttemptStats(ctx context.Context, did string, since time.Time) (SentinelRecipientAttemptStats, error) {
	var stats SentinelRecipientAttemptStats
	err := s.db.QueryRowContext(ctx, `
		SELECT
		  COUNT(DISTINCT recipient_hash) AS unique_attempted,
		  COALESCE(SUM(CASE WHEN bounced = 1 THEN 1 ELSE 0 END), 0) AS unique_bounced
		FROM sentinel_recipient_attempts
		WHERE member_did = ? AND first_attempted >= ?`,
		did, formatTime(since)).Scan(&stats.UniqueAttempted, &stats.UniqueBounced)
	if err != nil {
		return stats, fmt.Errorf("list recipient attempt stats: %w", err)
	}
	return stats, nil
}

// SentinelOverrideType values accepted by InsertSentinelOverride. The
// schema is permissive (any TEXT) for forward compatibility but the
// admin handler gates writes to this set so the column doesn't
// accumulate typos. Rule evaluation switches on these constants.
const (
	// SentinelOverrideAllowlist exempts the sender from threshold-based
	// detection entirely. threshold_mult is ignored in this mode.
	SentinelOverrideAllowlist = "allowlist"
	// SentinelOverrideThresholdMult scales the per-rule thresholds the
	// engine applies to this sender. Values >1 are more permissive
	// (e.g. 2.0 = double the bounce-rate threshold); values <1 are
	// stricter. Must be positive.
	SentinelOverrideThresholdMult = "threshold_mult"
)

// InsertSentinelOverride appends an override row for `did`, marking
// any prior active row for the same DID as superseded. Both ops happen
// inside one transaction so a crash can never leave two active
// overrides on the same sender. Returns the new row's ID.
//
// The "active" predicate is `superseded_at = ” AND (expires_at = ”
// OR expires_at > now)` — same shape GetActiveSentinelOverrides reads.
// Expired-but-not-superseded rows are NOT marked superseded by this
// call; they expire on the read side. Rule evaluation only considers active
// rows, so this stays correct.
func (s *Store) InsertSentinelOverride(ctx context.Context, o *SentinelOverride, reason, createdBy string, now time.Time) (int64, error) {
	if o == nil {
		return 0, errors.New("sentinel override: nil row")
	}
	if o.MemberDID == "" || o.OverrideType == "" {
		return 0, errors.New("sentinel override: missing required fields")
	}
	if createdBy == "" {
		return 0, errors.New("sentinel override: created_by required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin override tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.checkDeliverySender(ctx, tx, o.MemberDID); err != nil {
		return 0, fmt.Errorf("check Sentinel override sender: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO sentinel_overrides
		    (member_did, override_type, threshold_mult, reason, created_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		o.MemberDID, o.OverrideType, o.ThresholdMult, reason, createdBy,
		formatTime(now), formatTimeOrEmpty(o.ExpiresAt))
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return 0, fmt.Errorf("insert sentinel override: %w", err)
	}
	newID, _ := res.LastInsertId()

	// Mark any other active row for this DID as superseded — same DID,
	// not yet superseded, NOT the row we just inserted. The
	// expires_at predicate is intentionally omitted: an unexpired
	// allowlist that was superseded by a stricter threshold_mult
	// override should still show as superseded so the audit trail
	// reflects the operator's actual intent.
	if _, err := tx.ExecContext(ctx, `
		UPDATE sentinel_overrides
		SET superseded_at = ?, superseded_by = ?
		WHERE member_did = ? AND superseded_at = '' AND id <> ?`,
		formatTime(now), newID, o.MemberDID, newID); err != nil {
		_ = s.recordIfBusy("update", err)
		return 0, fmt.Errorf("supersede prior overrides: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit override tx: %w", err)
	}
	o.ID = newID
	o.CreatedAt = now
	o.Reason = reason
	o.CreatedBy = createdBy
	return newID, nil
}

// GetSentinelOverride returns one override row by ID, or
// ErrSentinelOverrideNotFound if no row matches. Used by the admin
// handler to surface the just-inserted row in the POST response.
func (s *Store) GetSentinelOverride(ctx context.Context, id int64) (*SentinelOverride, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, member_did, override_type, threshold_mult, reason, created_by, created_at, expires_at
		FROM sentinel_overrides WHERE id = ?`, id)
	o := &SentinelOverride{}
	var createdAt, expiresAt string
	err := row.Scan(&o.ID, &o.MemberDID, &o.OverrideType, &o.ThresholdMult,
		&o.Reason, &o.CreatedBy, &createdAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSentinelOverrideNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get sentinel override: %w", err)
	}
	o.CreatedAt = parseTime(createdAt)
	o.ExpiresAt = parseTime(expiresAt)
	return o, nil
}

// ErrSentinelOverrideNotFound is returned by GetSentinelOverride when
// no row matches the requested ID.
var ErrSentinelOverrideNotFound = errors.New("sentinel override not found")

// CountActiveSentinelOverridesByType returns the number of currently
// active (non-superseded, non-expired) overrides grouped by
// override_type. Used to populate the sentinel_overrides_active
// Prometheus gauge from the tick loop. The empty map (no rows) is a
// valid return value — callers seed the gauge to zero for known
// types so the metric never disappears.
func (s *Store) CountActiveSentinelOverridesByType(ctx context.Context, now time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT override_type, COUNT(*)
		FROM sentinel_overrides
		WHERE superseded_at = ''
		  AND (expires_at = '' OR expires_at > ?)
		GROUP BY override_type`, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("count active overrides: %w", err)
	}
	defer rows.Close()
	out := make(map[string]int64, 4)
	for rows.Next() {
		var t string
		var n int64
		if err := rows.Scan(&t, &n); err != nil {
			return nil, fmt.Errorf("scan override count: %w", err)
		}
		out[t] = n
	}
	return out, rows.Err()
}

// SentinelOverrideUnblock is the override_type written by the
// /admin/sentinel/{did}/unblock audit path (chainlink #727). Rows of
// this type are immediately superseded so they never affect active-
// override evaluation — they exist purely as a forensic record of who
// reversed a sentinel-originated suspension and why.
const SentinelOverrideUnblock = "unblock"

// InsertSentinelUnblockAudit writes one immediately-superseded row to
// sentinel_overrides documenting an operator's reversal of a
// sentinel-originated suspension. The row carries the prior suspend
// reason (so the audit trail captures the rule that fired) and the
// acting operator. Because superseded_at is set to `now` at insert
// time, the row never appears in GetActiveSentinelOverrides — it
// won't accidentally relax thresholds for the unblocked sender.
//
// Returns the new row's ID. Schema-permissive: override_type accepts
// any TEXT, so callers MUST pass SentinelOverrideUnblock to keep
// queries by type meaningful.
func (s *Store) InsertSentinelUnblockAudit(ctx context.Context, did, priorReason, actedBy string, now time.Time) (int64, error) {
	if did == "" {
		return 0, errors.New("sentinel unblock audit: missing did")
	}
	if actedBy == "" {
		return 0, errors.New("sentinel unblock audit: acted_by required")
	}
	res, err := s.execMailForDeliverySender(ctx, did, `
		INSERT INTO sentinel_overrides
		    (member_did, override_type, threshold_mult, reason, created_by, created_at, expires_at, superseded_at)
		VALUES (?, ?, 1.0, ?, ?, ?, '', ?)`,
		did, SentinelOverrideUnblock, priorReason, actedBy,
		formatTime(now), formatTime(now))
	if err != nil {
		_ = s.recordIfBusy("insert", err)
		return 0, fmt.Errorf("insert sentinel unblock audit: %w", err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// AckResult reports what AckSentinelAlert did. Created reports whether
// this call actually transitioned the row from un-acked to acked
// (false on repeat calls — idempotent ack). Alert is the post-ack row
// so callers can surface acknowledged_at to the operator.
type AckResult struct {
	Created bool
	Alert   *SentinelAlert
}

// ErrSentinelAlertNotFound is returned by AckSentinelAlert when no
// row matches the requested ID.
var ErrSentinelAlertNotFound = errors.New("sentinel alert not found")

// AckSentinelAlert sets acknowledged=1, acknowledged_by, and
// acknowledged_at on one row. Idempotent: if the row is already
// acknowledged, returns Created=false WITHOUT mutating
// acknowledged_at / acknowledged_by — preserves the first acker's
// identity and timestamp. Returns ErrSentinelAlertNotFound for an
// unknown id.
func (s *Store) AckSentinelAlert(ctx context.Context, id int64, ackedBy string, now time.Time) (*AckResult, error) {
	if id <= 0 {
		return nil, errors.New("sentinel ack: invalid id")
	}
	if ackedBy == "" {
		return nil, errors.New("sentinel ack: acked_by required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin ack tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var current SentinelAlert
	var createdAt, resolvedAt, ackAt string
	var ack int
	row := tx.QueryRowContext(ctx, `
		SELECT id, member_did, alert_tier, rule_name, summary, metrics_json, action_taken,
		       acknowledged, acknowledged_by, acknowledged_at, created_at, resolved_at,
		       delivery_attempts, last_delivery_error, delivery_status
		FROM sentinel_alerts WHERE id = ?`, id)
	if err := row.Scan(&current.ID, &current.MemberDID, &current.AlertTier, &current.RuleName,
		&current.Summary, &current.MetricsJSON, &current.ActionTaken,
		&ack, &current.AcknowledgedBy, &ackAt, &createdAt, &resolvedAt,
		&current.DeliveryAttempts, &current.LastDeliveryError, &current.DeliveryStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSentinelAlertNotFound
		}
		return nil, fmt.Errorf("read alert: %w", err)
	}
	current.Acknowledged = ack != 0
	current.AcknowledgedAt = parseTime(ackAt)
	current.CreatedAt = parseTime(createdAt)
	current.ResolvedAt = parseTime(resolvedAt)

	if current.Acknowledged {
		// Idempotent path — leave the existing acker + timestamp alone.
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit ack tx: %w", err)
		}
		return &AckResult{Created: false, Alert: &current}, nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE sentinel_alerts
		SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
		WHERE id = ?`,
		ackedBy, formatTime(now), id); err != nil {
		_ = s.recordIfBusy("update", err)
		return nil, fmt.Errorf("ack sentinel alert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit ack tx: %w", err)
	}
	current.Acknowledged = true
	current.AcknowledgedBy = ackedBy
	// Round-trip through the storage format so the returned timestamp
	// matches the value that subsequent reads (and the idempotent-ack
	// path) will see. Without this the first-ack response carries
	// sub-second precision the persisted RFC3339 column dropped, and
	// callers can't compare it against later reads.
	current.AcknowledgedAt = parseTime(formatTime(now))
	return &AckResult{Created: true, Alert: &current}, nil
}

// formatTimeOrEmpty returns the formatted time or "" for the zero
// value. Used for nullable schema columns that we represent as empty
// strings rather than NULL.
func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

// UpdateSentinelTier persists the tier + clean-windows counter onto a
// profile. Called from the engine at rotation when rules dictate a
// transition.
func (s *Store) UpdateSentinelTier(ctx context.Context, did, tier string, cleanWindows int64, now time.Time) error {
	if did == "" || tier == "" {
		return errors.New("update tier: missing required fields")
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sentinel_profiles
		SET tier = ?, tier_changed_at = ?, clean_windows = ?, updated_at = ?
		WHERE member_did = ?`,
		tier, formatTime(now), cleanWindows, formatTime(now), did); err != nil {
		_ = s.recordIfBusy("update", err)
		return fmt.Errorf("update sentinel tier: %w", err)
	}
	return nil
}
