// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Webhook event types cover both message lifecycle and member safety. Keep
// this list aligned with AllWebhookEventTypes, the account UI, and the public
// webhook reference whenever the contract grows.
const (
	WebhookEventMessageDelivered       = "message.delivered"
	WebhookEventMessageDeliveryUnknown = "message.delivery_unknown"
	WebhookEventMessageBounced         = "message.bounced"
	WebhookEventMessageComplained      = "message.complained"
	WebhookEventAccountSuspended       = "account.suspended"
	WebhookEventAccountReactivated     = "account.reactivated"
	WebhookEventDomainPaused           = "domain.paused"
	WebhookEventDomainUnpaused         = "domain.unpaused"
	WebhookEventDomainVerified         = "domain.verified"
	WebhookEventPolicyApplied          = "policy.applied"
	WebhookEventPolicyCleared          = "policy.cleared"
	WebhookEventSubmissionRejected     = "submission.rejected"
	WebhookEventSubmissionThrottled    = "submission.throttled"
)

// LegacyWebhookDeliveryEventFilter is both the exact event set represented by
// wildcard subscriptions before member-health events were introduced and the
// safe default when a client omits eventFilter. All-event delivery now requires
// an explicit "*" so an unchanged client cannot silently gain safety events.
const LegacyWebhookDeliveryEventFilter = WebhookEventMessageDelivered + "," + WebhookEventMessageBounced + "," + WebhookEventMessageComplained

// AllWebhookEventTypes lists the event types accepted by create and update.
var AllWebhookEventTypes = []string{
	WebhookEventMessageDeliveryUnknown,
	WebhookEventMessageDelivered,
	WebhookEventMessageBounced,
	WebhookEventMessageComplained,
	WebhookEventAccountSuspended,
	WebhookEventAccountReactivated,
	WebhookEventDomainPaused,
	WebhookEventDomainUnpaused,
	WebhookEventDomainVerified,
	WebhookEventPolicyApplied,
	WebhookEventPolicyCleared,
	WebhookEventSubmissionRejected,
	WebhookEventSubmissionThrottled,
}

// Endpoint status values are persisted in webhook_endpoints.active. Disabling
// an endpoint preserves its configuration and delivery history for re-enabling.
const (
	WebhookEndpointActive   = 1
	WebhookEndpointDisabled = 0
)

// MaxWebhookAttempts is the dispatcher's attempt budget.
const MaxWebhookAttempts = 7

// MaxWebhookEndpointsPerMember includes active and disabled endpoints. The cap
// bounds delivery fan-out so one member cannot starve other members' deliveries.
const MaxWebhookEndpointsPerMember = 25

// ErrTooManyWebhookEndpoints means creating an endpoint would exceed the
// member's cap. The API returns HTTP 422 for this policy limit.
var ErrTooManyWebhookEndpoints = errors.New("relaystore: member has reached the webhook endpoint cap")

// ErrWebhookEndpointNotFound means no endpoint matches the requested scope.
var ErrWebhookEndpointNotFound = errors.New("relaystore: webhook endpoint not found")

// ErrWebhookDeliveryNotFound means no delivery matches the requested ID and DID.
var ErrWebhookDeliveryNotFound = errors.New("relaystore: webhook delivery not found")

// WebhookEndpoint is a member-owned outbound webhook configuration.
type WebhookEndpoint struct {
	ID             int64
	MemberDID      string
	URL            string
	Secret         string // plaintext in memory; encrypted at rest when the PII key is configured
	EventFilter    string // CSV of event types, or "*" for all
	Active         int    // 1 active, 0 disabled
	Description    string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	LastFiredAt    time.Time // most recent attempt against this endpoint
	LastStatus     int       // last HTTP status; zero also covers transport failures
	LastError      string
	DeliveredCount int64
	FailedCount    int64
}

// WebhookDelivery stores one event for one endpoint; retries reuse the row.
type WebhookDelivery struct {
	ID             string // wd_ prefix; see NewWebhookDeliveryID
	EndpointID     int64
	MemberDID      string // owner scope for delivery queries
	EventType      string
	Payload        []byte // JSON, signed and POSTed verbatim
	IdempotencyKey string // deduplicates non-empty keys per endpoint
	AttemptCount   int
	NextAttemptAt  time.Time
	LastStatus     int
	LastError      string
	SucceededAt    sql.NullTime
	DeadAt         sql.NullTime
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Status returns pending, delivered, or dead for display.
func (d *WebhookDelivery) Status() string {
	switch {
	case d.SucceededAt.Valid:
		return "delivered"
	case d.DeadAt.Valid:
		return "dead"
	default:
		return "pending"
	}
}

// migrateWebhooks creates missing tables and indexes for dispatcher polling,
// member history, and deduplication of non-empty endpoint/idempotency keys.
func (s *Store) migrateWebhooks() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS webhook_endpoints (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			url             TEXT NOT NULL,
			secret          TEXT NOT NULL,
			event_filter    TEXT NOT NULL DEFAULT '*',
			active          INTEGER NOT NULL DEFAULT 1,
			description     TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL,
			updated_at      TEXT NOT NULL,
			last_fired_at   TEXT NOT NULL DEFAULT '',
			last_status     INTEGER NOT NULL DEFAULT 0,
			last_error      TEXT NOT NULL DEFAULT '',
			delivered_count INTEGER NOT NULL DEFAULT 0,
			failed_count    INTEGER NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_did ON webhook_endpoints(member_did);
		CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_active ON webhook_endpoints(active);

		CREATE TABLE IF NOT EXISTS webhook_deliveries (
			id               TEXT PRIMARY KEY,
			endpoint_id      INTEGER NOT NULL REFERENCES webhook_endpoints(id),
			member_did       TEXT NOT NULL,
			event_type       TEXT NOT NULL,
			payload          BLOB NOT NULL,
			idempotency_key  TEXT NOT NULL DEFAULT '',
			attempt_count    INTEGER NOT NULL DEFAULT 0,
			next_attempt_at  TEXT NOT NULL,
			last_status      INTEGER NOT NULL DEFAULT 0,
			last_error       TEXT NOT NULL DEFAULT '',
			succeeded_at     TEXT NOT NULL DEFAULT '',
			dead_at          TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			updated_at       TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_endpoint ON webhook_deliveries(endpoint_id, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_member ON webhook_deliveries(member_did, created_at DESC);
		CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_pending
			ON webhook_deliveries(next_attempt_at)
			WHERE succeeded_at = '' AND dead_at = '';
		CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_deliveries_idempotent
			ON webhook_deliveries(endpoint_id, idempotency_key)
			WHERE idempotency_key != '';
	`); err != nil {
		return fmt.Errorf("create webhook tables: %w", err)
	}
	return nil
}

// NewWebhookDeliveryID returns wd_ followed by 16 random bytes encoded as hex.
// A random-source failure falls back to a timestamp so event emission can continue.
func NewWebhookDeliveryID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("wd_%d", time.Now().UnixNano())
	}
	return "wd_" + hex.EncodeToString(b)
}

// NewWebhookSecret returns 32 random bytes encoded as hex for endpoint HMAC signing.
func NewWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate webhook secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// NormalizeEventFilter validates known event types, trims whitespace, and removes
// duplicates in first-seen order. Empty or delimiter-only filters select the
// legacy message events; only an explicit "*" selects all events.
func NormalizeEventFilter(filter string) (string, error) {
	f := strings.TrimSpace(filter)
	if f == "" {
		return LegacyWebhookDeliveryEventFilter, nil
	}
	if f == "*" {
		return "*", nil
	}
	seen := map[string]struct{}{}
	var keep []string
	for _, raw := range strings.Split(f, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		valid := false
		for _, known := range AllWebhookEventTypes {
			if t == known {
				valid = true
				break
			}
		}
		if !valid {
			return "", fmt.Errorf("unknown event type %q", t)
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		keep = append(keep, t)
	}
	if len(keep) == 0 {
		return LegacyWebhookDeliveryEventFilter, nil
	}
	return strings.Join(keep, ","), nil
}

// FilterMatches checks a stored CSV filter. "*" matches every event; an empty
// filter matches none. It does not apply NormalizeEventFilter's legacy default.
func FilterMatches(filter, eventType string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return false
	}
	if f == "*" {
		return true
	}
	for _, t := range strings.Split(f, ",") {
		if strings.TrimSpace(t) == eventType {
			return true
		}
	}
	return false
}

// CreateWebhookEndpoint checks required fields, normalizes the event filter, and
// enforces MaxWebhookEndpointsPerMember across all member endpoints in the same
// transaction. The caller validates HTTPS and SSRF restrictions. Storage only
// requires a non-empty URL.
func (s *Store) CreateWebhookEndpoint(ctx context.Context, e *WebhookEndpoint) (int64, error) {
	if e.MemberDID == "" || e.URL == "" || e.Secret == "" {
		return 0, fmt.Errorf("webhook endpoint: member_did, url, secret required")
	}
	filter, err := NormalizeEventFilter(e.EventFilter)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webhook_endpoints WHERE member_did = ?`, e.MemberDID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count webhook_endpoints: %w", err)
	}
	if count >= MaxWebhookEndpointsPerMember {
		return 0, ErrTooManyWebhookEndpoints
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO webhook_endpoints (member_did, url, secret, event_filter, active, description, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.MemberDID, e.URL, "", filter, e.Active, e.Description, formatTime(now), formatTime(now),
	)
	if err != nil {
		return 0, fmt.Errorf("insert webhook_endpoint: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	encSecret, err := s.encryptPrivateText(e.Secret, "webhook_endpoints", "secret", strconv.FormatInt(id, 10))
	if err != nil {
		return 0, fmt.Errorf("encrypt webhook secret: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE webhook_endpoints SET secret=? WHERE id=?`, encSecret, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit webhook_endpoint: %w", err)
	}
	e.ID = id
	e.EventFilter = filter
	e.CreatedAt = now
	e.UpdatedAt = now
	return id, nil
}

// ListWebhookEndpoints returns owner-scoped endpoints, including disabled rows,
// ordered by creation time descending.
func (s *Store) ListWebhookEndpoints(ctx context.Context, did string) ([]*WebhookEndpoint, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, member_did, url, secret, event_filter, active, description,
		        created_at, updated_at, last_fired_at, last_status, last_error,
		        delivered_count, failed_count
		   FROM webhook_endpoints WHERE member_did = ? ORDER BY created_at DESC`, did)
	if err != nil {
		return nil, fmt.Errorf("list webhook_endpoints: %w", err)
	}
	defer rows.Close()
	var out []*WebhookEndpoint
	for rows.Next() {
		e := &WebhookEndpoint{}
		var createdAt, updatedAt, lastFiredAt string
		if err := rows.Scan(&e.ID, &e.MemberDID, &e.URL, &e.Secret, &e.EventFilter, &e.Active, &e.Description,
			&createdAt, &updatedAt, &lastFiredAt, &e.LastStatus, &e.LastError,
			&e.DeliveredCount, &e.FailedCount); err != nil {
			return nil, fmt.Errorf("scan webhook_endpoint: %w", err)
		}
		e.CreatedAt = parseTime(createdAt)
		e.UpdatedAt = parseTime(updatedAt)
		e.LastFiredAt = parseTime(lastFiredAt)
		if e.Secret, err = s.decryptPrivateText(e.Secret, "webhook_endpoints", "secret", strconv.FormatInt(e.ID, 10)); err != nil {
			return nil, fmt.Errorf("decrypt webhook secret id=%d: %w", e.ID, err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListWebhookEndpointsForOutbox returns only fields needed to create durable
// delivery rows. Signing secrets are loaded later by the dispatcher, so
// unrelated secret corruption cannot prevent Kafka acknowledgement or pin a
// member policy transition forever.
func (s *Store) ListWebhookEndpointsForOutbox(ctx context.Context, did string) ([]*WebhookEndpoint, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, member_did, event_filter, active
		   FROM webhook_endpoints WHERE member_did = ? ORDER BY created_at DESC`, did)
	if err != nil {
		return nil, fmt.Errorf("list webhook_endpoints for outbox: %w", err)
	}
	return scanWebhookEndpointsForOutbox(rows)
}

// ListWebhookEndpointsTx returns only the endpoint fields required to fan out
// an outbox event. The delivery worker loads and decrypts the secret later;
// secret corruption must not prevent an account suspension or domain pause.
func (s *Store) ListWebhookEndpointsTx(ctx context.Context, tx *sql.Tx, did string) ([]*WebhookEndpoint, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, member_did, event_filter, active
		   FROM webhook_endpoints WHERE member_did = ? ORDER BY created_at DESC`, did)
	if err != nil {
		return nil, fmt.Errorf("list webhook_endpoints for outbox: %w", err)
	}
	return scanWebhookEndpointsForOutbox(rows)
}

func scanWebhookEndpointsForOutbox(rows *sql.Rows) ([]*WebhookEndpoint, error) {
	defer rows.Close()
	var out []*WebhookEndpoint
	for rows.Next() {
		e := &WebhookEndpoint{}
		if err := rows.Scan(&e.ID, &e.MemberDID, &e.EventFilter, &e.Active); err != nil {
			return nil, fmt.Errorf("scan webhook_endpoint for outbox: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetWebhookEndpoint loads an endpoint, including disabled rows. A non-empty
// DID scopes ownership; an empty DID permits trusted dispatcher lookup by ID.
func (s *Store) GetWebhookEndpoint(ctx context.Context, id int64, did string) (*WebhookEndpoint, error) {
	q := `SELECT id, member_did, url, secret, event_filter, active, description,
	             created_at, updated_at, last_fired_at, last_status, last_error,
	             delivered_count, failed_count
	        FROM webhook_endpoints WHERE id = ?`
	args := []interface{}{id}
	if did != "" {
		q += ` AND member_did = ?`
		args = append(args, did)
	}
	row := s.db.QueryRowContext(ctx, q, args...)
	e := &WebhookEndpoint{}
	var createdAt, updatedAt, lastFiredAt string
	if err := row.Scan(&e.ID, &e.MemberDID, &e.URL, &e.Secret, &e.EventFilter, &e.Active, &e.Description,
		&createdAt, &updatedAt, &lastFiredAt, &e.LastStatus, &e.LastError,
		&e.DeliveredCount, &e.FailedCount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrWebhookEndpointNotFound
		}
		return nil, fmt.Errorf("get webhook_endpoint: %w", err)
	}
	e.CreatedAt = parseTime(createdAt)
	e.UpdatedAt = parseTime(updatedAt)
	e.LastFiredAt = parseTime(lastFiredAt)
	dec, err := s.decryptPrivateText(e.Secret, "webhook_endpoints", "secret", strconv.FormatInt(e.ID, 10))
	if err != nil {
		return nil, fmt.Errorf("decrypt webhook secret id=%d: %w", e.ID, err)
	}
	e.Secret = dec
	return e, nil
}

// UpdateWebhookEndpoint updates owner-scoped configuration without changing
// the signing secret. The caller validates the URL.
func (s *Store) UpdateWebhookEndpoint(ctx context.Context, e *WebhookEndpoint) error {
	filter, err := NormalizeEventFilter(e.EventFilter)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE webhook_endpoints
		    SET url = ?, event_filter = ?, active = ?, description = ?, updated_at = ?
		  WHERE id = ? AND member_did = ?`,
		e.URL, filter, e.Active, e.Description, formatTime(now), e.ID, e.MemberDID,
	)
	if err != nil {
		return fmt.Errorf("update webhook_endpoint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrWebhookEndpointNotFound
	}
	return nil
}

// RotateWebhookEndpointSecret replaces the owner-scoped secret and returns
// its plaintext for the member response.
func (s *Store) RotateWebhookEndpointSecret(ctx context.Context, id int64, did string) (string, error) {
	secret, err := NewWebhookSecret()
	if err != nil {
		return "", err
	}
	encSecret, err := s.encryptPrivateText(secret, "webhook_endpoints", "secret", strconv.FormatInt(id, 10))
	if err != nil {
		return "", fmt.Errorf("encrypt webhook secret: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE webhook_endpoints SET secret = ?, updated_at = ? WHERE id = ? AND member_did = ?`,
		encSecret, formatTime(time.Now().UTC()), id, did,
	)
	if err != nil {
		return "", fmt.Errorf("rotate webhook secret: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", ErrWebhookEndpointNotFound
	}
	return secret, nil
}

// DeleteWebhookEndpoint deletes the owner-scoped endpoint without cascading
// deliveries. With foreign keys enabled, retained deliveries prevent deletion.
func (s *Store) DeleteWebhookEndpoint(ctx context.Context, id int64, did string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM webhook_endpoints WHERE id = ? AND member_did = ?`, id, did)
	if err != nil {
		return fmt.Errorf("delete webhook_endpoint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrWebhookEndpointNotFound
	}
	return nil
}

// EnqueueWebhookDelivery inserts a dispatcher row. A duplicate non-empty
// endpoint/idempotency key returns the existing ID without another delivery.
func (s *Store) EnqueueWebhookDelivery(ctx context.Context, d *WebhookDelivery) (string, error) {
	return s.enqueueWebhookDelivery(ctx, s.db, d)
}

// EnqueueWebhookDeliveryTx inserts an outbox row in the caller's transaction.
func (s *Store) EnqueueWebhookDeliveryTx(ctx context.Context, tx *sql.Tx, d *WebhookDelivery) (string, error) {
	return s.enqueueWebhookDelivery(ctx, tx, d)
}

type webhookWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) enqueueWebhookDelivery(ctx context.Context, writer webhookWriter, d *WebhookDelivery) (string, error) {
	if d.ID == "" {
		d.ID = NewWebhookDeliveryID()
	}
	now := time.Now().UTC()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	if d.NextAttemptAt.IsZero() {
		d.NextAttemptAt = now
	}
	_, err := writer.ExecContext(ctx,
		`INSERT INTO webhook_deliveries
		   (id, endpoint_id, member_did, event_type, payload, idempotency_key,
		    attempt_count, next_attempt_at, last_status, last_error,
		    succeeded_at, dead_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0, '', '', '', ?, ?)`,
		d.ID, d.EndpointID, d.MemberDID, d.EventType, d.Payload, d.IdempotencyKey,
		formatTime(d.NextAttemptAt), formatTime(d.CreatedAt), formatTime(now),
	)
	if err != nil {
		// Return the existing row for an endpoint/idempotency-key collision.
		if strings.Contains(err.Error(), "UNIQUE constraint failed: idx_webhook_deliveries_idempotent") ||
			strings.Contains(err.Error(), "constraint failed: webhook_deliveries.endpoint_id, webhook_deliveries.idempotency_key") {
			var existingID string
			if e := writer.QueryRowContext(ctx,
				`SELECT id FROM webhook_deliveries WHERE endpoint_id = ? AND idempotency_key = ?`,
				d.EndpointID, d.IdempotencyKey).Scan(&existingID); e == nil {
				return existingID, nil
			}
		}
		return "", fmt.Errorf("enqueue webhook delivery: %w", err)
	}
	return d.ID, nil
}

// ClaimPendingWebhookDeliveries reads uncompleted rows due at or before now.
// A non-positive limit defaults to 50. It does not reserve rows; the dispatcher
// processes them serially.
func (s *Store) ClaimPendingWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]*WebhookDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, endpoint_id, member_did, event_type, payload, idempotency_key,
		        attempt_count, next_attempt_at, last_status, last_error,
		        succeeded_at, dead_at, created_at, updated_at
		   FROM webhook_deliveries
		  WHERE succeeded_at = '' AND dead_at = '' AND next_attempt_at <= ?
		  ORDER BY next_attempt_at ASC LIMIT ?`,
		formatTime(now), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("claim webhook deliveries: %w", err)
	}
	defer rows.Close()
	var out []*WebhookDelivery
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkWebhookDeliverySucceeded records success and increments the attempt and
// endpoint delivery counters in one transaction.
func (s *Store) MarkWebhookDeliverySucceeded(ctx context.Context, deliveryID string, endpointID int64, statusCode int) error {
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`UPDATE webhook_deliveries
		    SET succeeded_at = ?, last_status = ?, last_error = '', updated_at = ?,
		        attempt_count = attempt_count + 1
		  WHERE id = ?`, now, statusCode, now, deliveryID); err != nil {
		return fmt.Errorf("mark delivery succeeded: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE webhook_endpoints
		    SET last_fired_at = ?, last_status = ?, last_error = '',
		        delivered_count = delivered_count + 1, updated_at = ?
		  WHERE id = ?`, now, statusCode, now, endpointID); err != nil {
		return fmt.Errorf("mark endpoint succeeded: %w", err)
	}
	return tx.Commit()
}

// MarkWebhookDeliveryRetry records a failed attempt and endpoint counters in
// one transaction. The caller supplies the retry time and terminal-state decision.
func (s *Store) MarkWebhookDeliveryRetry(ctx context.Context, deliveryID string, endpointID int64, statusCode int, errMsg string, nextAttempt time.Time, dead bool) error {
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	deadVal := ""
	if dead {
		deadVal = now
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE webhook_deliveries
		    SET attempt_count = attempt_count + 1,
		        next_attempt_at = ?,
		        last_status = ?, last_error = ?,
		        dead_at = ?, updated_at = ?
		  WHERE id = ?`,
		formatTime(nextAttempt), statusCode, errMsg, deadVal, now, deliveryID); err != nil {
		return fmt.Errorf("mark delivery retry: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE webhook_endpoints
		    SET last_fired_at = ?, last_status = ?, last_error = ?,
		        failed_count = failed_count + 1, updated_at = ?
		  WHERE id = ?`, now, statusCode, errMsg, now, endpointID); err != nil {
		return fmt.Errorf("mark endpoint failed: %w", err)
	}
	return tx.Commit()
}

// ListWebhookDeliveries returns DID-scoped history, optionally limited to one
// endpoint, ordered by creation time descending. Limits outside 1..200 default
// to 50; negative offsets become zero.
func (s *Store) ListWebhookDeliveries(ctx context.Context, did string, endpointID int64, limit, offset int) ([]*WebhookDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	q := `SELECT id, endpoint_id, member_did, event_type, payload, idempotency_key,
	              attempt_count, next_attempt_at, last_status, last_error,
	              succeeded_at, dead_at, created_at, updated_at
	         FROM webhook_deliveries WHERE member_did = ?`
	args := []interface{}{did}
	if endpointID != 0 {
		q += ` AND endpoint_id = ?`
		args = append(args, endpointID)
	}
	q += ` ORDER BY created_at DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list webhook deliveries: %w", err)
	}
	defer rows.Close()
	var out []*WebhookDelivery
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetWebhookDelivery scopes the row to its stored member DID; missing and
// cross-account IDs both return ErrWebhookDeliveryNotFound.
func (s *Store) GetWebhookDelivery(ctx context.Context, id, did string) (*WebhookDelivery, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, endpoint_id, member_did, event_type, payload, idempotency_key,
		        attempt_count, next_attempt_at, last_status, last_error,
		        succeeded_at, dead_at, created_at, updated_at
		   FROM webhook_deliveries WHERE id = ? AND member_did = ?`, id, did)
	d, err := scanWebhookDelivery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrWebhookDeliveryNotFound
	}
	return d, err
}

// ReplayWebhookDelivery creates a new row for the owner-scoped event and
// endpoint, leaving the original unchanged. It rewrites payload.id to match the
// fresh X-Atmos-Delivery header and uses a replay-specific idempotency key.
func (s *Store) ReplayWebhookDelivery(ctx context.Context, id, did string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx,
		`SELECT id, endpoint_id, member_did, event_type, payload, idempotency_key,
		        attempt_count, next_attempt_at, last_status, last_error,
		        succeeded_at, dead_at, created_at, updated_at
		   FROM webhook_deliveries WHERE id = ? AND member_did = ?`, id, did)
	orig, err := scanWebhookDelivery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrWebhookDeliveryNotFound
	}
	if err != nil {
		return "", fmt.Errorf("load original delivery: %w", err)
	}

	newID := NewWebhookDeliveryID()
	newPayload, err := rewritePayloadID(orig.Payload, newID)
	if err != nil {
		return "", fmt.Errorf("rewrite replay payload: %w", err)
	}
	now := time.Now().UTC()
	newIdempotency := fmt.Sprintf("replay:%s:%d", orig.ID, now.UnixNano())

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO webhook_deliveries
		   (id, endpoint_id, member_did, event_type, payload, idempotency_key,
		    attempt_count, next_attempt_at, last_status, last_error,
		    succeeded_at, dead_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0, '', '', '', ?, ?)`,
		newID, orig.EndpointID, orig.MemberDID, orig.EventType, newPayload, newIdempotency,
		formatTime(now), formatTime(now), formatTime(now),
	); err != nil {
		return "", fmt.Errorf("insert replay delivery: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit replay: %w", err)
	}
	return newID, nil
}

// rewritePayloadID re-encodes a decoded JSON object with the replay ID.
// Payloads that fail decoding are returned unchanged.
func rewritePayloadID(raw []byte, newID string) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		// The delivery header still carries the fresh replay ID.
		return raw, nil
	}
	m["id"] = newID
	return json.Marshal(m)
}

// rowScanner allows list and single-row queries to share delivery decoding.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanWebhookDelivery(r rowScanner) (*WebhookDelivery, error) {
	d := &WebhookDelivery{}
	var nextAttempt, succeededAt, deadAt, createdAt, updatedAt string
	if err := r.Scan(&d.ID, &d.EndpointID, &d.MemberDID, &d.EventType, &d.Payload, &d.IdempotencyKey,
		&d.AttemptCount, &nextAttempt, &d.LastStatus, &d.LastError,
		&succeededAt, &deadAt, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	d.NextAttemptAt = parseTime(nextAttempt)
	d.CreatedAt = parseTime(createdAt)
	d.UpdatedAt = parseTime(updatedAt)
	if succeededAt != "" {
		t := parseTime(succeededAt)
		d.SucceededAt = sql.NullTime{Time: t, Valid: true}
	}
	if deadAt != "" {
		t := parseTime(deadAt)
		d.DeadAt = sql.NullTime{Time: t, Valid: true}
	}
	return d, nil
}
