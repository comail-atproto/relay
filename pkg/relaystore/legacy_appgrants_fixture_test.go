// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (s *Store) CreateAppGrant(ctx context.Context, g *AppGrant) error {
	if g == nil {
		return errors.New("relaystore: CreateAppGrant: nil grant")
	}
	if g.MemberDID == "" || g.AppDID == "" || g.Domain == "" {
		return errors.New("relaystore: CreateAppGrant: member_did, app_did, and domain required")
	}
	created := g.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	res, err := s.execAccountWrite(ctx,
		`INSERT INTO app_grants (member_did, app_did, domain, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, '')`,
		g.MemberDID, g.AppDID, g.Domain, formatTime(created),
	)
	if err != nil {
		return fmt.Errorf("create app grant: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("create app grant last insert id: %w", err)
	}
	g.ID = id
	g.CreatedAt = created
	return nil
}

func (s *Store) RevokeAppGrant(ctx context.Context, id int64, memberDID string) error {
	_, err := s.execAccountWrite(ctx,
		`UPDATE app_grants SET revoked_at = ?
		 WHERE id = ? AND member_did = ?`,
		formatTime(time.Now().UTC()), id, memberDID,
	)
	if err != nil {
		return fmt.Errorf("revoke app grant: %w", err)
	}
	return nil
}
