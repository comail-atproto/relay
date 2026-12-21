// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// --- Feedback Events ---

// FeedbackEvent records a bounce or complaint event.
type FeedbackEvent struct {
	ID        int64
	MemberDID string
	EventType string // bounce_hard, bounce_soft, complaint
	MessageID string
	Recipient string
	Details   string
	CreatedAt time.Time
}

func (s *Store) InsertFeedbackEvent(ctx context.Context, e *FeedbackEvent) (int64, error) {
	hosted, err := s.hostedSender(ctx, s.db, e.MemberDID)
	if err != nil {
		return 0, err
	}
	if hosted {
		copy := *e
		copy.MessageID = s.messageKey(e.MessageID)
		copy.Recipient = s.recipientKey(e.MemberDID, e.Recipient)
		copy.Details = loghash.ScrubAddresses(e.Details)
		e = &copy
	}
	res, err := s.execMailForDeliverySender(ctx, e.MemberDID,
		`INSERT INTO feedback_events (member_did, event_type, message_id, recipient, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		e.MemberDID, e.EventType, e.MessageID, e.Recipient, e.Details, formatTime(e.CreatedAt),
	)
	if err != nil {
		return 0, fmt.Errorf("insert feedback event: %w", err)
	}
	return res.LastInsertId()
}

// ComplaintEvent contains only metadata safe for the owner of the sending domain.
type ComplaintEvent struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Domain    string    `json:"domain"`
	Provider  string    `json:"provider"`
	MessageID *int64    `json:"messageId,omitempty"`
}

func (s *Store) migrateComplaintDeliveries() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS complaint_deliveries (
			feedback_id INTEGER NOT NULL REFERENCES feedback_events(id) ON DELETE CASCADE,
			delivery_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
			unique_delivery INTEGER NOT NULL,
			PRIMARY KEY (feedback_id, delivery_id)
		);
		CREATE INDEX IF NOT EXISTS idx_complaint_deliveries_delivery ON complaint_deliveries(delivery_id);`)
	if err != nil {
		return fmt.Errorf("create complaint deliveries: %w", err)
	}
	return nil
}

// Record the matching deliveries while accepting the report. A match may
// expire, but neither a later send nor the loss of a conflicting row can
// change which domain or delivery the report was about.
func (s *Store) linkComplaintDeliveries(ctx context.Context, tx *sql.Tx, feedbackID int64, did, domain, messageID, recipient string) error {
	if domain == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
		WITH matches AS (
			SELECT id, from_addr, to_addr, is_test, cleared_at FROM messages
			WHERE member_did = ? AND message_id IN (?, ?)
		), eligible AS (
			SELECT COUNT(*) FROM matches
			HAVING MIN(lower(substr(from_addr, -length(?) - 1)) = '@' || ?) = 1
			  AND MAX(is_test) = 0 AND MAX(cleared_at) = ''
		)
		INSERT INTO complaint_deliveries (feedback_id, delivery_id, unique_delivery)
		SELECT ?, matches.id, COUNT(*) OVER () = 1 FROM matches CROSS JOIN eligible
		WHERE (? = '' OR matches.to_addr = ?)
		  AND ? NOT LIKE '%.warmup@%' AND ? NOT LIKE '%.test-send@%'`,
		did, messageID, s.messageKey(messageID), domain, domain, feedbackID, recipient, recipient, messageID, messageID)
	return err
}

// ListMemberComplaints reads the same member's complaint evidence while at
// least one of the originally linked deliveries remains in storage.
func (s *Store) ListMemberComplaints(ctx context.Context, did, domain string, since time.Time, before int64, limit int) ([]ComplaintEvent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.id, f.created_at,
		       CASE f.details
		         WHEN 'provider=gmail' THEN 'gmail'
		         WHEN 'provider=microsoft' THEN 'microsoft'
		         WHEN 'provider=yahoo' THEN 'yahoo'
		         WHEN 'provider=other' THEN 'other'
		         ELSE 'unknown'
		       END,
		       CASE WHEN MAX(c.unique_delivery) = 1 THEN MIN(m.id) END
		FROM feedback_events f
		JOIN complaint_deliveries c ON c.feedback_id = f.id
		JOIN messages m ON m.id = c.delivery_id AND m.member_did = f.member_did
		WHERE f.member_did = ? AND f.event_type = 'complaint'
		  AND f.created_at >= ? AND (? = 0 OR f.id < ?)
		GROUP BY f.id
		HAVING MIN(lower(substr(m.from_addr, -length(?) - 1)) = '@' || ?) = 1
		  AND MAX(m.is_test) = 0 AND MAX(m.cleared_at) = ''
		ORDER BY f.id DESC LIMIT ?`, did, formatTime(since), before, before, domain, domain, limit)
	if err != nil {
		return nil, fmt.Errorf("list member complaints: %w", err)
	}
	defer rows.Close()
	events := make([]ComplaintEvent, 0, limit)
	for rows.Next() {
		event := ComplaintEvent{Domain: domain}
		var stamp string
		if err := rows.Scan(&event.ID, &stamp, &event.Provider, &event.MessageID); err != nil {
			return nil, fmt.Errorf("scan member complaint: %w", err)
		}
		event.Timestamp = parseTime(stamp).UTC()
		events = append(events, event)
	}
	return events, rows.Err()
}

// NormalizeComplaintProvider maps the reporter User-Agent to a bounded value.
func NormalizeComplaintProvider(ua string) string {
	ua = strings.ToLower(ua)
	switch {
	case strings.Contains(ua, "google") || strings.Contains(ua, "gmail"):
		return "gmail"
	case strings.Contains(ua, "microsoft") || strings.Contains(ua, "outlook"):
		return "microsoft"
	case strings.Contains(ua, "yahoo"):
		return "yahoo"
	default:
		return "other"
	}
}
