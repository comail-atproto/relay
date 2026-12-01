// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Inbound SMTP audit records let operators inspect traffic without tailing logs.
// The SMTP caller treats insert failures as best effort so audit storage cannot
// reject an accepted message.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const (
	InboundClassBounceDSN      = "bounce-dsn"
	InboundClassDMARCAggregate = "dmarc-aggregate" // DMARC rua report received at postmaster@
	InboundClassFBLARF         = "fbl-arf"
	InboundClassOperator       = "operator" // postmaster@ / abuse@ — operator-monitored
	InboundClassReply          = "reply"    // forwarded human reply to a member inbox
	InboundClassSRSBounce      = "srs-bounce"
	InboundClassUnknown        = "unknown"
)

const (
	InboundDispForwarded = "forwarded"
	InboundDispProcessed = "processed"
	InboundDispDropped   = "dropped"
)

type InboundMessage struct {
	ID             int64
	ReceivedAt     time.Time
	EnvelopeFrom   string
	EnvelopeTo     string
	LocalPart      string
	Domain         string
	Classification string
	MemberDID      string // empty if unattributable
	Subject        string
	SizeBytes      int64
	RawHeaders     string
	PayloadSummary string
	Disposition    string
}

// ListInboundFilter omits classification, DID, and time constraints when zero.
// Nonpositive limits default to 100; limits above 500 are capped.
type ListInboundFilter struct {
	Classification string
	MemberDID      string
	Since          time.Time // inclusive lower bound on received_at
	Until          time.Time // exclusive upper bound on received_at
	Limit          int
	Offset         int
}

func (s *Store) migrateInboundMessages() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS inbound_messages (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			received_at       TEXT NOT NULL,
			envelope_from     TEXT NOT NULL,
			envelope_to       TEXT NOT NULL,
			local_part        TEXT NOT NULL,
			domain            TEXT NOT NULL,
			classification    TEXT NOT NULL DEFAULT '',
			member_did        TEXT NOT NULL DEFAULT '',
			subject           TEXT NOT NULL DEFAULT '',
			size_bytes        INTEGER NOT NULL,
			raw_headers       TEXT NOT NULL,
			payload_summary   TEXT NOT NULL DEFAULT '',
			disposition       TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_inbound_messages_received_at
			ON inbound_messages(received_at DESC);
		CREATE INDEX IF NOT EXISTS idx_inbound_messages_member_did
			ON inbound_messages(member_did, received_at DESC);
		CREATE INDEX IF NOT EXISTS idx_inbound_messages_classification
			ON inbound_messages(classification, received_at DESC);
	`)
	if err != nil {
		return fmt.Errorf("create inbound_messages: %w", err)
	}
	return nil
}

// InsertInboundMessage returns the new row ID and truncates the subject to 200 bytes.
func (s *Store) InsertInboundMessage(ctx context.Context, m *InboundMessage) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO inbound_messages
		    (received_at, envelope_from, envelope_to, local_part, domain,
		     classification, member_did, subject, size_bytes,
		     raw_headers, payload_summary, disposition)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		formatTime(m.ReceivedAt), m.EnvelopeFrom, m.EnvelopeTo, m.LocalPart, m.Domain,
		m.Classification, m.MemberDID, truncate(m.Subject, 200), m.SizeBytes,
		m.RawHeaders, m.PayloadSummary, m.Disposition,
	)
	if err != nil {
		return 0, fmt.Errorf("insert inbound message: %w", err)
	}
	return res.LastInsertId()
}

// PurgeOldInboundMessages deletes rows received before the cutoff. Raw envelopes
// and headers contain third-party PII; the daily retention sweep uses a 30-day cutoff.
func (s *Store) PurgeOldInboundMessages(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM inbound_messages WHERE received_at < ?`,
		formatTime(before),
	)
	if err != nil {
		return 0, fmt.Errorf("purge old inbound messages: %w", err)
	}
	return res.RowsAffected()
}

// GetInboundMessage performs an unscoped lookup and returns (nil, nil) if missing.
func (s *Store) GetInboundMessage(ctx context.Context, id int64) (*InboundMessage, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, received_at, envelope_from, envelope_to, local_part, domain,
		        classification, member_did, subject, size_bytes,
		        raw_headers, payload_summary, disposition
		 FROM inbound_messages WHERE id = ?`, id,
	)
	return scanInboundMessage(row)
}

// ListInboundMessages returns matching rows newest first, breaking ties by ID.
// An empty MemberDID leaves the query unscoped.
func (s *Store) ListInboundMessages(ctx context.Context, f ListInboundFilter) ([]InboundMessage, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	var where []string
	var args []any
	if f.Classification != "" {
		where = append(where, "classification = ?")
		args = append(args, f.Classification)
	}
	if f.MemberDID != "" {
		where = append(where, "member_did = ?")
		args = append(args, f.MemberDID)
	}
	if !f.Since.IsZero() {
		where = append(where, "received_at >= ?")
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, "received_at < ?")
		args = append(args, formatTime(f.Until))
	}

	q := `SELECT id, received_at, envelope_from, envelope_to, local_part, domain,
	        classification, member_did, subject, size_bytes,
	        raw_headers, payload_summary, disposition
	      FROM inbound_messages`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list inbound messages: %w", err)
	}
	defer rows.Close()

	var out []InboundMessage
	for rows.Next() {
		m, err := scanInboundMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// CountInboundByMember counts classifications for the exact DID, including an
// empty DID for unattributed mail. A zero since includes all history; otherwise
// the received-at cutoff is inclusive.
func (s *Store) CountInboundByMember(ctx context.Context, did string, since time.Time) (map[string]int64, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if since.IsZero() {
		rows, err = s.db.QueryContext(ctx,
			`SELECT classification, COUNT(*) FROM inbound_messages
			 WHERE member_did = ?
			 GROUP BY classification`, did,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT classification, COUNT(*) FROM inbound_messages
			 WHERE member_did = ? AND received_at >= ?
			 GROUP BY classification`, did, formatTime(since),
		)
	}
	if err != nil {
		return nil, fmt.Errorf("count inbound by member: %w", err)
	}
	defer rows.Close()

	out := make(map[string]int64)
	for rows.Next() {
		var class string
		var count int64
		if err := rows.Scan(&class, &count); err != nil {
			return nil, fmt.Errorf("scan inbound count: %w", err)
		}
		out[class] = count
	}
	return out, rows.Err()
}

func scanInboundMessage(sc scanner) (*InboundMessage, error) {
	var m InboundMessage
	var receivedAt string
	err := sc.Scan(
		&m.ID, &receivedAt, &m.EnvelopeFrom, &m.EnvelopeTo, &m.LocalPart, &m.Domain,
		&m.Classification, &m.MemberDID, &m.Subject, &m.SizeBytes,
		&m.RawHeaders, &m.PayloadSummary, &m.Disposition,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan inbound message: %w", err)
	}
	m.ReceivedAt = parseTime(receivedAt)
	return &m, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
