// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Relay-local event store. Replaces Druid for Osprey rule-evaluation events.
//
// The relay consumes Osprey's `osprey.execution_results` Kafka topic and
// inserts one row per decoded event. Kafka offset is UNIQUE: re-reading
// the same offset (consumer restart, rebalance) is a no-op via
// `INSERT OR IGNORE`. That is the ONLY dedup primitive — __action_id
// resets between worker restarts, so it is unreliable.
//
// ingested_at is relay-local wall time; event_timestamp is extracted
// from Osprey's __timestamp field. Index on event_timestamp makes the
// admin UI's "recent events" pagination cheap.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// RelayEvent is one decoded Osprey execution-results message.
type RelayEvent struct {
	ID              int64
	ActionID        int64
	KafkaOffset     int64
	IngestedAt      time.Time
	EventTimestamp  time.Time
	ActionName      string // relay_attempt, delivery_result, relay_rejected, bounce_received, member_suspended
	EventType       string
	SenderDID       string
	SenderDomain    string
	RecipientDomain string
	SMTPCode        *int // nullable — Osprey emits null for non-delivery events
	DeliveryStatus  string
	RejectReason    string
	// ContentFingerprint is the hex-sha256 over normalized (subject, body)
	// on relay_attempt events. Empty for event types that don't carry one
	// (delivery_result, relay_rejected, bounce_received, member_suspended).
	// Indexed: the primary read pattern is "find other DIDs that emitted
	// the same fingerprint in window", which is a point query on this column.
	ContentFingerprint string
	Verdicts           []string // Osprey __verdicts (e.g. ["reject"])
	LabelsApplied      []string // Osprey __entity_label_mutations (e.g. ["SenderDID/trusted_sender/1"])
	Raw                string   // full decoded JSON, kept for audit
}

// ListRelayEventsFilter narrows the rows returned by ListRelayEvents.
// Zero values mean "no constraint" for that field.
type ListRelayEventsFilter struct {
	SenderDID       string
	ActionName      string
	RecipientDomain string    // exact match on recipient_domain ("" = any)
	DeliveryStatus  string    // exact match on delivery_status ("" = any)
	Since           time.Time // inclusive lower bound on event_timestamp
	Until           time.Time // exclusive upper bound on event_timestamp
	Limit           int       // default 50, max 500
	Offset          int
	// ShadowOnly restricts the result to events whose labels_applied JSON
	// contains at least one "shadow:" label. Used by /admin/shadow-verdicts
	// to surface observation-only rule verdicts without mixing them into
	// the main event stream.
	ShadowOnly bool
}

func (s *Store) migrateRelayEvents() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS relay_events (
			id                 INTEGER PRIMARY KEY AUTOINCREMENT,
			action_id          INTEGER NOT NULL,
			kafka_offset       INTEGER NOT NULL UNIQUE,
			ingested_at        TEXT NOT NULL,
			event_timestamp    TEXT NOT NULL,
			action_name        TEXT NOT NULL,
			event_type         TEXT NOT NULL,
			sender_did         TEXT NOT NULL DEFAULT '',
			sender_domain      TEXT NOT NULL DEFAULT '',
			recipient_domain   TEXT NOT NULL DEFAULT '',
			smtp_code          INTEGER,
			delivery_status    TEXT NOT NULL DEFAULT '',
			reject_reason      TEXT NOT NULL DEFAULT '',
			verdicts           TEXT NOT NULL DEFAULT '[]',
			labels_applied     TEXT NOT NULL DEFAULT '[]',
			raw                TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_relay_events_sender_did ON relay_events(sender_did, event_timestamp DESC);
		CREATE INDEX IF NOT EXISTS idx_relay_events_action_name ON relay_events(action_name, event_timestamp DESC);
		CREATE INDEX IF NOT EXISTS idx_relay_events_event_timestamp ON relay_events(event_timestamp DESC);
	`)
	if err != nil {
		return fmt.Errorf("create relay_events: %w", err)
	}

	// content_fingerprint added after the table shipped — ADD COLUMN is
	// guarded by a pragma_table_info check so re-applying the migration
	// on an already-upgraded DB is a no-op (same pattern as members /
	// member_domains migrations in store.go).
	var hasFingerprint int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('relay_events') WHERE name = 'content_fingerprint'`).Scan(&hasFingerprint)
	if hasFingerprint == 0 {
		if _, err := s.db.Exec(`ALTER TABLE relay_events ADD COLUMN content_fingerprint TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add content_fingerprint column: %w", err)
		}
	}
	// Index the fingerprint for the primary read pattern: "show me every
	// other DID that emitted this fingerprint in the last N hours". The
	// partial-index form keeps it cheap — the vast majority of rows have
	// empty fingerprints (non-relay_attempt events) and we don't want them
	// bloating the index.
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_relay_events_fingerprint ON relay_events(content_fingerprint, event_timestamp DESC) WHERE content_fingerprint != ''`); err != nil {
		return fmt.Errorf("create fingerprint index: %w", err)
	}
	return nil
}

// InsertRelayEvent persists one event. Idempotent on kafka_offset —
// re-inserting the same offset is a no-op (returns nil), which is the
// dedup contract consumers rely on after restart.
func (s *Store) InsertRelayEvent(ctx context.Context, e *RelayEvent) error {
	_, err := s.InsertRelayEventIfNew(ctx, e)
	return err
}

// InsertRelayEventIfNew is the idempotent insert form used by the Kafka
// consumer. The bool is true only when this call created the durable row.
// Callers use it to avoid double-counting metrics on a replay while still
// retrying separately-idempotent outbox projection before committing Kafka.
func (s *Store) InsertRelayEventIfNew(ctx context.Context, e *RelayEvent) (bool, error) {
	verdictsJSON, err := json.Marshal(defaultStrings(e.Verdicts))
	if err != nil {
		return false, fmt.Errorf("marshal verdicts: %w", err)
	}
	labelsJSON, err := json.Marshal(defaultStrings(e.LabelsApplied))
	if err != nil {
		return false, fmt.Errorf("marshal labels_applied: %w", err)
	}

	var smtpCode any
	if e.SMTPCode != nil {
		smtpCode = *e.SMTPCode
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO relay_events (
			action_id, kafka_offset, ingested_at, event_timestamp,
			action_name, event_type, sender_did, sender_domain, recipient_domain,
			smtp_code, delivery_status, reject_reason, content_fingerprint,
			verdicts, labels_applied, raw
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ActionID, e.KafkaOffset, formatTime(e.IngestedAt), formatTime(e.EventTimestamp),
		e.ActionName, e.EventType, e.SenderDID, e.SenderDomain, e.RecipientDomain,
		smtpCode, e.DeliveryStatus, e.RejectReason, e.ContentFingerprint,
		string(verdictsJSON), string(labelsJSON), e.Raw,
	)
	if err != nil {
		return false, fmt.Errorf("insert relay event: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("relay event rows affected: %w", err)
	}
	return rows == 1, nil
}

// ListRelayEvents returns events matching the filter, newest first.
// Default limit is 50, capped at 500 to bound memory.
func (s *Store) ListRelayEvents(ctx context.Context, f ListRelayEventsFilter) ([]RelayEvent, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var where []string
	var args []any
	if f.SenderDID != "" {
		where = append(where, "sender_did = ?")
		args = append(args, f.SenderDID)
	}
	if f.ActionName != "" {
		where = append(where, "action_name = ?")
		args = append(args, f.ActionName)
	}
	if f.RecipientDomain != "" {
		where = append(where, "recipient_domain = ?")
		args = append(args, f.RecipientDomain)
	}
	if f.DeliveryStatus != "" {
		where = append(where, "delivery_status = ?")
		args = append(args, f.DeliveryStatus)
	}
	if !f.Since.IsZero() {
		where = append(where, "event_timestamp >= ?")
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, "event_timestamp < ?")
		args = append(args, formatTime(f.Until))
	}
	if f.ShadowOnly {
		// labels_applied is a JSON array of mutation strings shaped like
		// "Entity/label/action" (see how eventToRow / verdictSummary
		// decodes it). A shadow label surfaces as ".../shadow:<name>/..."
		// so filtering on "/shadow:" catches it regardless of entity
		// type, without matching a literal "shadow:" that might appear
		// elsewhere as non-label text.
		where = append(where, `labels_applied LIKE '%/shadow:%'`)
	}

	q := `SELECT id, action_id, kafka_offset, ingested_at, event_timestamp,
		action_name, event_type, sender_did, sender_domain, recipient_domain,
		smtp_code, delivery_status, reject_reason, content_fingerprint,
		verdicts, labels_applied, raw
		FROM relay_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY event_timestamp DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list relay events: %w", err)
	}
	defer rows.Close()

	var out []RelayEvent
	for rows.Next() {
		e, err := scanRelayEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// EventTypeSelector restricts a member-facing events query to rows whose
// action_name matches and (when DeliveryStatus != "") whose
// delivery_status also matches. Selectors are OR'd together inside the
// query: a row is returned if it matches ANY selector.
//
// This is the seam between the internal relay_events vocabulary
// (action_name / delivery_status) and the public webhook vocabulary
// surfaced by GET /v1/events. The caller (cmd/relay/events_api.go) owns
// the mapping; the store only knows how to apply selectors.
type EventTypeSelector struct {
	ActionName     string
	DeliveryStatus string // "" means any status
}

// ListRelayEventsByCursorFilter parameterizes a keyset-paginated,
// member-scoped read of relay_events.
//
// Ordering is (event_timestamp DESC, id DESC) — the same total order the
// keyset cursor encodes. That order is stable under concurrent inserts:
// a row inserted between two page reads gets a newer timestamp (and a
// higher id), so it sorts strictly ahead of any cursor already issued
// and can never shift a page boundary backwards. No row a client has
// already seen is repeated, and no older row is skipped.
type ListRelayEventsByCursorFilter struct {
	// SenderDID scopes the query to a single member. REQUIRED: an empty
	// SenderDID returns zero rows (fail-closed) so a caller that forgets
	// to scope can never spill another member's events.
	SenderDID string
	// Selectors restricts to a set of (action_name, delivery_status)
	// shapes. REQUIRED: an empty slice returns zero rows (fail-closed)
	// rather than every event type — internal types (relay_attempt,
	// member_suspended, dmarc_*) must never leak through this path.
	Selectors []EventTypeSelector
	// Since, when non-zero, is an inclusive lower bound on event_timestamp.
	Since time.Time
	// HasCursor + CursorTime + CursorID position the keyset. When
	// HasCursor is false the query starts from the newest row. When set,
	// only rows strictly older than (CursorTime, CursorID) in the
	// (event_timestamp DESC, id DESC) order are returned.
	HasCursor  bool
	CursorTime time.Time
	CursorID   int64
	// Limit caps the rows returned. Defaults to 50, hard-capped at 200.
	Limit int
}

// ListRelayEventsByCursor returns events matching the filter using
// keyset (cursor) pagination ordered by (event_timestamp DESC, id DESC).
// Unlike ListRelayEvents (LIMIT/OFFSET), this is stable under concurrent
// inserts — see ListRelayEventsByCursorFilter for why. It powers the
// member-facing GET /v1/events pull API and is fail-closed on both the
// member scope and the selector set.
func (s *Store) ListRelayEventsByCursor(ctx context.Context, f ListRelayEventsByCursorFilter) ([]RelayEvent, error) {
	// Fail closed: never run an unscoped or unfiltered query on this
	// path. Both guards matter independently — a missing DID would leak
	// every member's events; an empty selector set would leak internal
	// event types not part of the public vocabulary.
	if f.SenderDID == "" || len(f.Selectors) == 0 {
		return nil, nil
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	where := []string{"sender_did = ?"}
	args := []any{f.SenderDID}

	// OR the selectors together. A selector with an empty ActionName is
	// skipped defensively; if every selector is empty we fail closed.
	var sel []string
	for _, sl := range f.Selectors {
		if sl.ActionName == "" {
			continue
		}
		if sl.DeliveryStatus != "" {
			sel = append(sel, "(action_name = ? AND delivery_status = ?)")
			args = append(args, sl.ActionName, sl.DeliveryStatus)
		} else {
			sel = append(sel, "action_name = ?")
			args = append(args, sl.ActionName)
		}
	}
	if len(sel) == 0 {
		return nil, nil
	}
	where = append(where, "("+strings.Join(sel, " OR ")+")")

	if !f.Since.IsZero() {
		where = append(where, "event_timestamp >= ?")
		args = append(args, formatTime(f.Since))
	}

	if f.HasCursor {
		// Keyset predicate for ORDER BY event_timestamp DESC, id DESC:
		// rows strictly "after" the cursor are those with an older
		// timestamp, or the same timestamp and a smaller id. event_timestamp
		// is compared as its stored RFC3339 string (lexicographic order
		// matches chronological order for fixed-width RFC3339).
		where = append(where, "(event_timestamp < ? OR (event_timestamp = ? AND id < ?))")
		ct := formatTime(f.CursorTime)
		args = append(args, ct, ct, f.CursorID)
	}

	q := `SELECT id, action_id, kafka_offset, ingested_at, event_timestamp,
		action_name, event_type, sender_did, sender_domain, recipient_domain,
		smtp_code, delivery_status, reject_reason, content_fingerprint,
		verdicts, labels_applied, raw
		FROM relay_events WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY event_timestamp DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list relay events by cursor: %w", err)
	}
	defer rows.Close()

	var out []RelayEvent
	for rows.Next() {
		e, err := scanRelayEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// LastKafkaOffset returns the highest kafka_offset seen, or -1 if none.
// The consumer resumes from LastKafkaOffset()+1 on startup.
func (s *Store) LastKafkaOffset(ctx context.Context) (int64, error) {
	var offset sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT MAX(kafka_offset) FROM relay_events`,
	).Scan(&offset)
	if err != nil {
		return -1, fmt.Errorf("last kafka offset: %w", err)
	}
	if !offset.Valid {
		return -1, nil
	}
	return offset.Int64, nil
}

// CountEventsByAction returns a map of action_name → row count for events
// with event_timestamp >= since. Used by the rules summary page.
func (s *Store) CountEventsByAction(ctx context.Context, since time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT action_name, COUNT(*) FROM relay_events
		 WHERE event_timestamp >= ?
		 GROUP BY action_name`,
		formatTime(since),
	)
	if err != nil {
		return nil, fmt.Errorf("count events by action: %w", err)
	}
	defer rows.Close()

	out := make(map[string]int64)
	for rows.Next() {
		var name string
		var count int64
		if err := rows.Scan(&name, &count); err != nil {
			return nil, fmt.Errorf("scan action count: %w", err)
		}
		out[name] = count
	}
	return out, rows.Err()
}

// EventsForSender returns the most-recent events for the given DID.
// Convenience wrapper around ListRelayEvents.
func (s *Store) EventsForSender(ctx context.Context, did string, limit int) ([]RelayEvent, error) {
	return s.ListRelayEvents(ctx, ListRelayEventsFilter{
		SenderDID: did,
		Limit:     limit,
	})
}

// ListEventsForSenderPage returns all event types for an operator's sender
// view, including internal types excluded from member views. An empty DID
// returns nil to prevent an unscoped read. The cursor orders by
// event_timestamp DESC, id DESC and selects strictly older rows.
// Nonpositive limits default to 50; limits above 200 are capped.
func (s *Store) ListEventsForSenderPage(ctx context.Context, did string, hasCursor bool, cursorTime time.Time, cursorID int64, limit int) ([]RelayEvent, error) {
	if did == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"sender_did = ?"}
	args := []any{did}
	if hasCursor {
		where = append(where, "(event_timestamp < ? OR (event_timestamp = ? AND id < ?))")
		ct := formatTime(cursorTime)
		args = append(args, ct, ct, cursorID)
	}
	q := `SELECT id, action_id, kafka_offset, ingested_at, event_timestamp,
		action_name, event_type, sender_did, sender_domain, recipient_domain,
		smtp_code, delivery_status, reject_reason, content_fingerprint,
		verdicts, labels_applied, raw
		FROM relay_events WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY event_timestamp DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list events for sender page: %w", err)
	}
	defer rows.Close()
	var out []RelayEvent
	for rows.Next() {
		e, err := scanRelayEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// CountEventsByActionForSender counts every event for a sender, independent
// of pagination. An empty DID returns an empty map to prevent unscoped reads.
func (s *Store) CountEventsByActionForSender(ctx context.Context, did string) (map[string]int64, error) {
	out := make(map[string]int64)
	if did == "" {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT action_name, COUNT(*) FROM relay_events WHERE sender_did = ? GROUP BY action_name`, did)
	if err != nil {
		return nil, fmt.Errorf("count events by action for sender: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var count int64
		if err := rows.Scan(&name, &count); err != nil {
			return nil, fmt.Errorf("scan sender action count: %w", err)
		}
		out[name] = count
	}
	return out, rows.Err()
}

// CountSenderFailures counts relay_rejected and bounced-delivery events
// across all pages. An empty DID returns zero to prevent an unscoped read.
func (s *Store) CountSenderFailures(ctx context.Context, did string) (int, error) {
	if did == "" {
		return 0, nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM relay_events WHERE sender_did = ?
		 AND (action_name = 'relay_rejected' OR delivery_status = 'bounced')`, did,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("count sender failures: %w", err)
	}
	return n, nil
}

// CountLabelsApplied returns a map of label-verdict-name → count for
// events in the window. Label mutations come in as "Entity/label/action"
// strings (e.g. "SenderDID/trusted_sender/1"); we extract the middle
// label name for the summary page.
func (s *Store) CountLabelsApplied(ctx context.Context, since time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT labels_applied FROM relay_events WHERE event_timestamp >= ?`,
		formatTime(since),
	)
	if err != nil {
		return nil, fmt.Errorf("count labels applied: %w", err)
	}
	defer rows.Close()

	out := make(map[string]int64)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan labels_applied: %w", err)
		}
		var labels []string
		if err := json.Unmarshal([]byte(raw), &labels); err != nil {
			// Skip malformed rows rather than fail the whole query.
			continue
		}
		for _, l := range labels {
			name := extractLabelName(l)
			if name == "" {
				continue
			}
			out[name]++
		}
	}
	return out, rows.Err()
}

// extractLabelName turns "SenderDID/trusted_sender/1" into "trusted_sender".
// Returns "" for an unrecognizably-shaped label string.
func extractLabelName(mutation string) string {
	parts := strings.Split(mutation, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func scanRelayEvent(sc scanner) (*RelayEvent, error) {
	var e RelayEvent
	var ingestedAt, eventTimestamp string
	var smtpCode sql.NullInt64
	var verdicts, labels string

	err := sc.Scan(
		&e.ID, &e.ActionID, &e.KafkaOffset, &ingestedAt, &eventTimestamp,
		&e.ActionName, &e.EventType, &e.SenderDID, &e.SenderDomain, &e.RecipientDomain,
		&smtpCode, &e.DeliveryStatus, &e.RejectReason, &e.ContentFingerprint,
		&verdicts, &labels, &e.Raw,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan relay event: %w", err)
	}
	e.IngestedAt = parseTime(ingestedAt)
	e.EventTimestamp = parseTime(eventTimestamp)
	if smtpCode.Valid {
		code := int(smtpCode.Int64)
		e.SMTPCode = &code
	}
	// Malformed verdicts/labels columns don't fail the whole read — log by
	// leaving the slice nil so admin UI still renders the row.
	_ = json.Unmarshal([]byte(verdicts), &e.Verdicts)
	_ = json.Unmarshal([]byte(labels), &e.LabelsApplied)
	return &e, nil
}

// defaultStrings returns an empty slice for nil, so JSON-encodes as [] not null.
func defaultStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
