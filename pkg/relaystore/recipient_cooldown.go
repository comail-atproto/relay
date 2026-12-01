// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// RecipientSoftBounceCooldown defers a recipient for 24 hours after three
// distinct soft failures within seven days. A successful delivery resets the
// history. It uses retained feedback, so expiry survives relay restarts without
// creating a permanent suppression or changing sender reputation.
func (s *Store) RecipientSoftBounceCooldown(ctx context.Context, memberDID, recipient string, now time.Time) (time.Time, error) {
	var failures int64
	var latest string
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT COALESCE(NULLIF(fe.message_id, ''), 'event:' || fe.id)),
		       COALESCE(MAX(fe.created_at), '')
		FROM feedback_events fe
		WHERE fe.member_did = ? AND lower(fe.recipient) IN (?, ?) AND fe.event_type = 'bounce_soft'
		  AND fe.created_at >= ? AND fe.created_at <= ?
		  AND fe.message_id NOT LIKE '%.warmup@%' AND fe.message_id NOT LIKE '%.test-send@%'
		  AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.member_did = fe.member_did
		      AND m.message_id = fe.message_id AND (m.is_test != 0 OR m.cleared_at != ''))
		  AND fe.created_at > COALESCE((SELECT MAX(m.delivered_at) FROM messages m
		      WHERE m.member_did = fe.member_did AND lower(m.to_addr) = lower(fe.recipient)
		        AND m.status = 'sent' AND m.is_test = 0 AND m.delivered_at >= ?), '')`,
		memberDID, strings.ToLower(recipient), s.recipientKey(memberDID, recipient), formatTime(now.Add(-7*24*time.Hour)), formatTime(now),
		formatTime(now.Add(-7*24*time.Hour)),
	).Scan(&failures, &latest)
	if err != nil {
		return time.Time{}, fmt.Errorf("recipient cooldown: %w", err)
	}
	if failures < 3 {
		return time.Time{}, nil
	}
	at := parseTime(latest)
	if at.IsZero() {
		return time.Time{}, fmt.Errorf("recipient cooldown: invalid failure timestamp")
	}
	until := at.Add(24 * time.Hour)
	if !until.After(now) {
		return time.Time{}, nil
	}
	return until, nil
}
