// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
)

var ErrInvalidInboxSendingPause = errors.New("invalid Inbox sending pause")

type InboxSendingPause struct {
	Paused    bool
	ChangedAt time.Time
}

func (s *Store) migrateInboxSendingPauses() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS inbox_sending_pauses (
		actor_did TEXT PRIMARY KEY NOT NULL,
		paused INTEGER NOT NULL CHECK (paused IN (0, 1)),
		changed_at TEXT NOT NULL
	)`)
	return err
}

func (s *Store) GetInboxSendingPause(ctx context.Context, did string) (InboxSendingPause, error) {
	return readInboxSendingPause(ctx, s.db, did)
}

func readInboxSendingPause(ctx context.Context, query rowQuerier, did string) (InboxSendingPause, error) {
	var state InboxSendingPause
	var changedAt string
	err := query.QueryRowContext(ctx, `SELECT paused, changed_at FROM inbox_sending_pauses WHERE actor_did=?`, did).Scan(&state.Paused, &changedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return InboxSendingPause{}, nil
	}
	state.ChangedAt = parseTime(changedAt)
	return state, err
}

// InboxSendingPaused checks the emergency hold for the shared from-domain and,
// when supplied, the separate sending-only hold for an Inbox actor.
func (s *Store) InboxSendingPaused(ctx context.Context, did, senderDomain string) (bool, error) {
	if did == "" && !strings.EqualFold(senderDomain, "comail.at") {
		return false, nil
	}
	var paused bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM inbox_sending_pauses
		WHERE paused=1 AND ((actor_did=? AND ?<>'') OR (actor_did='' AND ?)))`,
		did, did, strings.EqualFold(senderDomain, "comail.at")).Scan(&paused)
	return paused, err
}

// SetInboxSendingPause persists the hold and its operator audit together. An
// empty DID addresses the global shared domain hold; Inbox actors do not need
// a Relay member row. Reputation and account suspension state is independent.
func (s *Store) SetInboxSendingPause(ctx context.Context, did string, paused bool, reason, actor string) (InboxSendingPause, error) {
	reason = strings.TrimSpace(reason)
	if (did != "" && !didpkg.Valid(did)) || !didpkg.Valid(actor) || reason == "" || len(reason) > 500 || strings.ContainsAny(reason, "\x00\r\n") {
		return InboxSendingPause{}, ErrInvalidInboxSendingPause
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InboxSendingPause{}, err
	}
	defer tx.Rollback()

	now := formatTime(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `INSERT INTO inbox_sending_pauses(actor_did,paused,changed_at)
		SELECT ?,?,? WHERE ? OR EXISTS(SELECT 1 FROM inbox_sending_pauses WHERE actor_did=?)
		ON CONFLICT(actor_did) DO UPDATE SET paused=excluded.paused, changed_at=excluded.changed_at
		WHERE inbox_sending_pauses.paused<>excluded.paused`, did, paused, now, paused, did)
	if err != nil {
		return InboxSendingPause{}, fmt.Errorf("write Inbox sending pause: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return InboxSendingPause{}, err
	}
	if changed != 0 {
		action, target := "inbox_sending.pause", did
		if !paused {
			action = "inbox_sending.resume"
		}
		if target == "" {
			target = "comail.at"
		}
		if err := recordOperatorAction(ctx, tx, actor, "atproto", action, target, reason, now); err != nil {
			return InboxSendingPause{}, err
		}
	}
	state, err := readInboxSendingPause(ctx, tx, did)
	if err != nil {
		return InboxSendingPause{}, err
	}
	return state, tx.Commit()
}
