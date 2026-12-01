// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// SenderReputation aggregates a member's send / bounce / complaint counts
// over a rolling window, plus the current suspension state. It feeds the
// labeler's clean-sender computation and gives operators an
// at-a-glance view of any member's deliverability posture.
type SenderReputation struct {
	DID          string    `json:"did"`
	Since        time.Time `json:"since"`
	Until        time.Time `json:"until"`
	Total        int64     `json:"total"`        // delivery_result + relay_rejected
	Bounces      int64     `json:"bounces"`      // hard bounce_received
	Complaints   int64     `json:"complaints"`   // FBL/ARF complaints attributed to this DID
	SuspendedNow bool      `json:"suspendedNow"` // Effective sending status is suspended.
}

// SenderReputation returns the per-DID rollup for events with
// event_timestamp >= since. The Until field is set to time.Now() at the
// moment of the call so callers can pin the window for downstream use.
//
// The DID is not validated here — callers should pass a syntactically
// valid did:plc / did:web string. An unknown DID returns a zero-count
// rollup (Total=0, Bounces=0, Complaints=0, SuspendedNow=false), not an
// error: that is the same shape as a known member who has not sent in
// the window, and the caller can decide what to do.
func (s *Store) SenderReputation(ctx context.Context, did string, since time.Time) (*SenderReputation, error) {
	until := time.Now().UTC()
	rep := &SenderReputation{
		DID:   did,
		Since: since.UTC(),
		Until: until,
	}

	sinceStr := formatTime(since.UTC())

	// Total + Bounces from relay_events. One scan is enough since the
	// counts are cheap and we want both anyway; using two queries keeps
	// the WHERE clauses readable and the indexes well-used
	// (idx_relay_events_sender_did + the action_name secondary index).
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM relay_events
		 WHERE sender_did = ? AND event_timestamp >= ?
		   AND action_name IN ('delivery_result','relay_rejected')`,
		did, sinceStr,
	).Scan(&rep.Total); err != nil {
		return nil, fmt.Errorf("count total events: %w", err)
	}

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM relay_events
		 WHERE sender_did = ? AND event_timestamp >= ?
		   AND action_name = 'bounce_received'
		   AND CASE WHEN json_valid(raw) THEN COALESCE(
		       json_extract(raw, '$.BounceType'),
		       json_extract(raw, '$.bounce_type'),
		       ''
		     ) ELSE '' END = 'hard'`,
		did, sinceStr,
	).Scan(&rep.Bounces); err != nil {
		return nil, fmt.Errorf("count hard-bounce events: %w", err)
	}

	// Only processed FBLs count as reputation evidence. Unattributed and
	// duplicate reports remain visible to operators but do not move scores.
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM inbound_messages
		 WHERE member_did = ? AND received_at >= ?
		   AND classification = ? AND disposition = ?`,
		did, sinceStr, InboundClassFBLARF, InboundDispProcessed,
	).Scan(&rep.Complaints); err != nil {
		return nil, fmt.Errorf("count complaints: %w", err)
	}

	// Suspension state. A missing member row is not a SQL error — it
	// just means we have no record of this DID in members, treat it as
	// not suspended (the labeler will then evaluate purely on send
	// volume, which is correct).
	status, err := s.readMemberStatus(ctx, s.accountsDB, s.db, did)
	switch {
	case err == sql.ErrNoRows:
		rep.SuspendedNow = false
	case err != nil:
		return nil, fmt.Errorf("read member status: %w", err)
	default:
		rep.SuspendedNow = status == StatusSuspended
	}

	return rep, nil
}
