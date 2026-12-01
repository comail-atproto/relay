// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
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
