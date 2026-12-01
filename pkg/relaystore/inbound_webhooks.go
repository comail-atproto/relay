// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Inbound webhook endpoints use DID-scoped access. Secrets and static headers
// are encrypted when piiKey is configured; legacy stores without a key keep
// plaintext values. Delivery payloads contain raw email and need retention limits.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Payload mode 'raw' sends message/rfc822 bytes; 'form' sends the message in
// an application/x-www-form-urlencoded email field.
const (
	InboundPayloadModeRaw  = "raw"
	InboundPayloadModeForm = "form"
)

const (
	InboundDeliveryQueued     = "queued"
	InboundDeliveryDelivered  = "delivered"
	InboundDeliveryDeadLetter = "dead_letter"
)

// MaxInboundWebhookEndpointsPerMember counts all endpoints, including disabled ones.
const MaxInboundWebhookEndpointsPerMember = 25

// MaxInboundWebhookPayloadBytes caps queued message payloads at 10 MiB.
const MaxInboundWebhookPayloadBytes = 10 * 1024 * 1024

// MaxInboundWebhookAttempts is the delivery worker's total attempt budget.
// The worker chooses retry delays; storage methods do not enforce this budget.
const MaxInboundWebhookAttempts = 8

// ErrTooManyInboundWebhookEndpoints reports that the owner has reached the endpoint cap.
var ErrTooManyInboundWebhookEndpoints = errors.New("relaystore: member has reached the inbound webhook endpoint cap")

// ErrInboundWebhookEndpointNotFound hides whether an endpoint is absent or
// owned by another DID. Delivery updates also return it for missing or terminal rows.
var ErrInboundWebhookEndpointNotFound = errors.New("relaystore: inbound webhook endpoint not found")

// ErrInboundWebhookPayloadTooLarge reports a payload above MaxInboundWebhookPayloadBytes.
var ErrInboundWebhookPayloadTooLarge = errors.New("relaystore: inbound webhook payload exceeds size cap")

// ErrInvalidInboundPayloadMode reports an unsupported endpoint payload mode.
var ErrInvalidInboundPayloadMode = errors.New("relaystore: invalid inbound webhook payload_mode")

// InboundWebhookEndpoint is a member-owned inbound message destination.
type InboundWebhookEndpoint struct {
	ID            int64
	OwnerDID      string
	URL           string
	HMACSecret    string            // plaintext in memory; encrypted with configured piiKey
	PayloadMode   string            // 'raw' | 'form'
	StaticHeaders map[string]string // JSON at rest; encrypted with configured piiKey
	CreatedAt     time.Time
	DisabledAt    time.Time // zero = active
}

// InboundWebhookDelivery stores a queued message and its retry state.
type InboundWebhookDelivery struct {
	ID            int64
	EndpointID    int64
	AliasID       int64
	Payload       []byte
	EnvelopeFrom  string
	EnvelopeTo    string
	AuthResults   string
	Attempts      int
	NextAttemptAt time.Time
	Status        string // 'queued' | 'delivered' | 'dead_letter'
	CreatedAt     time.Time
	DeliveredAt   time.Time
	// Retained with the payload so message purge cannot bypass application checks.
	ApplicationBounce bool
}

func validInboundPayloadMode(mode string) bool {
	switch mode {
	case InboundPayloadModeRaw, InboundPayloadModeForm:
		return true
	}
	return false
}

// NewInboundWebhookSecret returns 32 random bytes encoded as hex.
func NewInboundWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate inbound webhook secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// CreateInboundWebhookEndpoint generates a new secret and returns it for one-time
// display. It encrypts the secret and static headers when piiKey is configured.
// The caller must validate HTTPS and apply SSRF protection. The endpoint cap
// includes disabled rows and is checked in the insertion transaction.
func (s *Store) CreateInboundWebhookEndpoint(ctx context.Context, e *InboundWebhookEndpoint) (int64, string, error) {
	if e.OwnerDID == "" || e.URL == "" {
		return 0, "", fmt.Errorf("inbound webhook endpoint: owner_did, url required")
	}
	if e.PayloadMode == "" {
		e.PayloadMode = InboundPayloadModeRaw
	}
	if !validInboundPayloadMode(e.PayloadMode) {
		return 0, "", ErrInvalidInboundPayloadMode
	}
	secret, err := NewInboundWebhookSecret()
	if err != nil {
		return 0, "", err
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, "", fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbound_webhook_endpoints WHERE owner_did = ?`, e.OwnerDID,
	).Scan(&count); err != nil {
		return 0, "", fmt.Errorf("count inbound_webhook_endpoints: %w", err)
	}
	if count >= MaxInboundWebhookEndpointsPerMember {
		return 0, "", ErrTooManyInboundWebhookEndpoints
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inbound_webhook_endpoints (owner_did, url, hmac_secret, payload_mode, static_headers, created_at, disabled_at)
		 VALUES (?, ?, ?, ?, ?, ?, '')`,
		e.OwnerDID, e.URL, "", e.PayloadMode, "", formatTime(now),
	)
	if err != nil {
		return 0, "", fmt.Errorf("insert inbound_webhook_endpoint: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, "", err
	}
	encSecret, err := s.encryptPrivateText(secret, "inbound_webhook_endpoints", "hmac_secret", strconv.FormatInt(id, 10))
	if err != nil {
		return 0, "", fmt.Errorf("encrypt inbound webhook secret: %w", err)
	}
	encHeaders, err := s.encryptStaticHeaders(e.StaticHeaders, id)
	if err != nil {
		return 0, "", fmt.Errorf("encrypt inbound webhook static_headers: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inbound_webhook_endpoints SET hmac_secret=?, static_headers=? WHERE id=?`, encSecret, encHeaders, id); err != nil {
		return 0, "", err
	}
	if err := tx.Commit(); err != nil {
		return 0, "", fmt.Errorf("commit inbound_webhook_endpoint: %w", err)
	}
	e.ID = id
	e.HMACSecret = secret
	e.CreatedAt = now
	return id, secret, nil
}

// ListInboundWebhookEndpoints returns the owner's endpoints, including disabled
// ones, newest first. The per-owner endpoint cap bounds this list.
func (s *Store) ListInboundWebhookEndpoints(ctx context.Context, did string) ([]*InboundWebhookEndpoint, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, owner_did, url, hmac_secret, payload_mode, static_headers, created_at, disabled_at
		   FROM inbound_webhook_endpoints WHERE owner_did = ? ORDER BY created_at DESC`, did)
	if err != nil {
		return nil, fmt.Errorf("list inbound_webhook_endpoints: %w", err)
	}
	defer rows.Close()
	var out []*InboundWebhookEndpoint
	for rows.Next() {
		e, err := scanInboundWebhookEndpoint(rows, s)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetInboundWebhookEndpoint includes disabled endpoints. A nonempty did scopes
// the lookup; an empty did permits unscoped access for the trusted delivery worker.
// Missing and differently owned endpoints return ErrInboundWebhookEndpointNotFound.
func (s *Store) GetInboundWebhookEndpoint(ctx context.Context, id int64, did string) (*InboundWebhookEndpoint, error) {
	q := `SELECT id, owner_did, url, hmac_secret, payload_mode, static_headers, created_at, disabled_at
	        FROM inbound_webhook_endpoints WHERE id = ?`
	args := []interface{}{id}
	if did != "" {
		q += ` AND owner_did = ?`
		args = append(args, did)
	}
	row := s.db.QueryRowContext(ctx, q, args...)
	e, err := scanInboundWebhookEndpoint(row, s)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInboundWebhookEndpointNotFound
	}
	return e, err
}

// DisableInboundWebhookEndpoint disables an active endpoint owned by did.
// Missing, differently owned, and already disabled rows return the same sentinel.
func (s *Store) DisableInboundWebhookEndpoint(ctx context.Context, id int64, did string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE inbound_webhook_endpoints SET disabled_at = ? WHERE id = ? AND owner_did = ? AND disabled_at = ''`,
		formatTime(time.Now().UTC()), id, did,
	)
	if err != nil {
		return fmt.Errorf("disable inbound_webhook_endpoint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInboundWebhookEndpointNotFound
	}
	return nil
}

// EnqueueInboundWebhookDelivery enforces the payload cap. Zero creation and
// next-attempt times default to now; the payload is stored without column encryption.
func (s *Store) EnqueueInboundWebhookDelivery(ctx context.Context, d *InboundWebhookDelivery) (int64, error) {
	if len(d.Payload) > MaxInboundWebhookPayloadBytes {
		return 0, ErrInboundWebhookPayloadTooLarge
	}
	now := time.Now().UTC()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	if d.NextAttemptAt.IsZero() {
		d.NextAttemptAt = now
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO inbound_webhook_deliveries
		   (endpoint_id, alias_id, payload, envelope_from, envelope_to, auth_results,
		    attempts, next_attempt_at, status, created_at, delivered_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, ?, 'queued', ?, '')`,
		d.EndpointID, d.AliasID, d.Payload, d.EnvelopeFrom, d.EnvelopeTo, d.AuthResults,
		formatTime(d.NextAttemptAt), formatTime(d.CreatedAt),
	)
	if err != nil {
		return 0, fmt.Errorf("enqueue inbound webhook delivery: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	d.ID = id
	return id, nil
}

// DueInboundWebhookDeliveries reads queued deliveries due at or before now,
// earliest first. It defaults nonpositive limits to 50 and does not claim rows.
func (s *Store) DueInboundWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]*InboundWebhookDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, endpoint_id, alias_id, payload, envelope_from, envelope_to, auth_results,
		        attempts, next_attempt_at, status, created_at, delivered_at, application_bounce
		   FROM inbound_webhook_deliveries
		  WHERE status = 'queued' AND next_attempt_at <= ?
		  ORDER BY next_attempt_at ASC LIMIT ?`,
		formatTime(now), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("due inbound webhook deliveries: %w", err)
	}
	defer rows.Close()
	var out []*InboundWebhookDelivery
	for rows.Next() {
		d, err := scanInboundWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkInboundWebhookDelivered stamps a queued delivery and increments its attempts.
// Missing or terminal rows return ErrInboundWebhookEndpointNotFound.
func (s *Store) MarkInboundWebhookDelivered(ctx context.Context, id int64) error {
	now := formatTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx,
		`UPDATE inbound_webhook_deliveries
		    SET status = 'delivered', delivered_at = ?, attempts = attempts + 1
		  WHERE id = ? AND status = 'queued'`,
		now, id)
	if err != nil {
		return fmt.Errorf("mark inbound webhook delivered: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInboundWebhookEndpointNotFound
	}
	return nil
}

// MarkInboundWebhookDeadLetter moves a queued delivery to dead_letter and
// increments its attempts. Missing or terminal rows return ErrInboundWebhookEndpointNotFound.
func (s *Store) MarkInboundWebhookDeadLetter(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE inbound_webhook_deliveries
		    SET status = 'dead_letter', attempts = attempts + 1
		  WHERE id = ? AND status = 'queued'`,
		id)
	if err != nil {
		return fmt.Errorf("mark inbound webhook dead_letter: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInboundWebhookEndpointNotFound
	}
	return nil
}

// PurgeInboundWebhookDeadLetters deletes dead letters created before the UTC
// cutoff and returns the number deleted.
func (s *Store) PurgeInboundWebhookDeadLetters(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM inbound_webhook_deliveries
		  WHERE status = 'dead_letter' AND created_at < ?`,
		formatTime(olderThan.UTC()))
	if err != nil {
		return 0, fmt.Errorf("purge inbound webhook dead letters: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

// PurgeInboundWebhookTerminalDeliveries deletes delivered and dead-lettered rows
// created before the UTC cutoff to limit raw-email retention. Queued rows remain.
func (s *Store) PurgeInboundWebhookTerminalDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM inbound_webhook_deliveries
		  WHERE status IN ('dead_letter', 'delivered') AND created_at < ?`,
		formatTime(olderThan.UTC()))
	if err != nil {
		return 0, fmt.Errorf("purge inbound webhook terminal deliveries: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

// RescheduleInboundWebhookDelivery increments attempts and stores the caller's
// next-attempt time in UTC. It only updates queued rows; missing or terminal rows
// return ErrInboundWebhookEndpointNotFound.
func (s *Store) RescheduleInboundWebhookDelivery(ctx context.Context, id int64, nextAttemptAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE inbound_webhook_deliveries
		    SET attempts = attempts + 1, next_attempt_at = ?
		  WHERE id = ? AND status = 'queued'`,
		formatTime(nextAttemptAt.UTC()), id)
	if err != nil {
		return fmt.Errorf("reschedule inbound webhook delivery: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInboundWebhookEndpointNotFound
	}
	return nil
}

// CountInboundWebhookDeliveries counts all queued rows, including future retries,
// and reports the oldest creation age in seconds. An empty queue returns (0, 0, nil).
func (s *Store) CountInboundWebhookDeliveries(ctx context.Context) (count int, oldestAgeSeconds int64, err error) {
	var oldestStr sql.NullString
	row := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(created_at) FROM inbound_webhook_deliveries WHERE status = 'queued'`,
	)
	if err := row.Scan(&count, &oldestStr); err != nil {
		return 0, 0, fmt.Errorf("count inbound webhook deliveries: %w", err)
	}
	if count == 0 || !oldestStr.Valid || oldestStr.String == "" {
		return count, 0, nil
	}
	oldest := parseTime(oldestStr.String)
	if oldest.IsZero() {
		return count, 0, nil
	}
	age := time.Since(oldest)
	if age < 0 {
		age = 0
	}
	return count, int64(age / time.Second), nil
}

// encryptStaticHeaders stores nonempty maps as JSON, encrypted when piiKey is
// configured. An empty map is stored as an empty string.
func (s *Store) encryptStaticHeaders(headers map[string]string, id int64) (string, error) {
	if len(headers) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(headers)
	if err != nil {
		return "", fmt.Errorf("marshal static headers: %w", err)
	}
	return s.encryptPrivateText(string(raw), "inbound_webhook_endpoints", "static_headers", strconv.FormatInt(id, 10))
}

// decryptStaticHeaders decodes encrypted or legacy plaintext JSON. An empty
// stored value returns nil.
func (s *Store) decryptStaticHeaders(stored string, id int64) (map[string]string, error) {
	if stored == "" {
		return nil, nil
	}
	dec, err := s.decryptPrivateText(stored, "inbound_webhook_endpoints", "static_headers", strconv.FormatInt(id, 10))
	if err != nil {
		return nil, fmt.Errorf("decrypt static headers: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(dec), &m); err != nil {
		return nil, fmt.Errorf("unmarshal static headers: %w", err)
	}
	return m, nil
}

func scanInboundWebhookEndpoint(r scanner, s *Store) (*InboundWebhookEndpoint, error) {
	e := &InboundWebhookEndpoint{}
	var createdAt, disabledAt string
	var encSecret, encHeaders string
	if err := r.Scan(&e.ID, &e.OwnerDID, &e.URL, &encSecret, &e.PayloadMode, &encHeaders,
		&createdAt, &disabledAt); err != nil {
		return nil, err
	}
	e.CreatedAt = parseTime(createdAt)
	e.DisabledAt = parseTime(disabledAt)
	dec, err := s.decryptPrivateText(encSecret, "inbound_webhook_endpoints", "hmac_secret", strconv.FormatInt(e.ID, 10))
	if err != nil {
		return nil, fmt.Errorf("decrypt inbound webhook secret id=%d: %w", e.ID, err)
	}
	e.HMACSecret = dec
	e.StaticHeaders, err = s.decryptStaticHeaders(encHeaders, e.ID)
	if err != nil {
		return nil, fmt.Errorf("decrypt inbound webhook static_headers id=%d: %w", e.ID, err)
	}
	return e, nil
}

func scanInboundWebhookDelivery(r scanner) (*InboundWebhookDelivery, error) {
	d := &InboundWebhookDelivery{}
	var nextAttempt, createdAt, deliveredAt string
	if err := r.Scan(&d.ID, &d.EndpointID, &d.AliasID, &d.Payload, &d.EnvelopeFrom,
		&d.EnvelopeTo, &d.AuthResults, &d.Attempts, &nextAttempt, &d.Status,
		&createdAt, &deliveredAt, &d.ApplicationBounce); err != nil {
		return nil, err
	}
	d.NextAttemptAt = parseTime(nextAttempt)
	d.CreatedAt = parseTime(createdAt)
	d.DeliveredAt = parseTime(deliveredAt)
	return d, nil
}
