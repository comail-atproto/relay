// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AppGrant is one (member_did, app_did, domain) authorization binding.
// It grants app_did the right to send on behalf of addresses at domain.
//
// Grant lifecycle: CreateAppGrant inserts a row with revoked_at empty.
// RevokeAppGrant stamps revoked_at. Re-granting inserts a NEW row so
// history is preserved. Active grant = revoked_at empty (= "").
//
// An AppGrant does not prove the app_did is who it claims to be —
// that is service-auth JWT verification (service auth issue 2/4).
// This type is purely the authorization record: is this app allowed
// to send from this domain for this member?
type AppGrant struct {
	ID        int64
	MemberDID string
	AppDID    string
	Domain    string
	CreatedAt time.Time
	// RevokedAt is zero when the grant is active.
	RevokedAt time.Time
}

// Active reports whether this grant is currently active (not revoked).
func (g AppGrant) Active() bool { return g.RevokedAt.IsZero() }

// ErrAppGrantNotFound is returned by RevokeAppGrant when the (id,
// member_did) pair has no matching row. Cross-DID hits return the
// SAME sentinel so the wire response cannot distinguish "not yours"
// from "doesn't exist".
var ErrAppGrantNotFound = errors.New("relaystore: app grant not found")

// ListAppGrantsByMember returns every app_grants row for a member,
// including revoked ones, ordered oldest-first. Used by the
// /account/app-grants UI so members can see their full grant history.
func (s *Store) ListAppGrantsByMember(ctx context.Context, memberDID string) ([]AppGrant, error) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT id, member_did, app_did, domain, created_at, revoked_at
		 FROM app_grants WHERE member_did = ? ORDER BY created_at ASC, id ASC`,
		memberDID,
	)
	if err != nil {
		return nil, fmt.Errorf("list app grants: %w", err)
	}
	defer rows.Close()
	return scanAppGrants(rows)
}

// ActiveGrant returns the active (non-revoked) grant for (appDID,
// domain), if any. Returns (grant, true, nil) on a hit, ({}, false,
// nil) on a miss or when the only matching grant is revoked.
// The context carries the member DID back to the caller so the send
// path can verify the member is still active without a second lookup.
func (s *Store) ActiveGrant(ctx context.Context, appDID, domain string) (AppGrant, bool, error) {
	var g AppGrant
	var createdAt, revokedAt string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT id, member_did, app_did, domain, created_at, revoked_at
		 FROM app_grants
		 WHERE app_did = ? AND domain = ? AND revoked_at = ''
		 ORDER BY created_at DESC, id DESC
		 LIMIT 1`,
		appDID, domain,
	).Scan(&g.ID, &g.MemberDID, &g.AppDID, &g.Domain, &createdAt, &revokedAt)
	if err == sql.ErrNoRows {
		return AppGrant{}, false, nil
	}
	if err != nil {
		return AppGrant{}, false, fmt.Errorf("active grant lookup: %w", err)
	}
	g.CreatedAt = parseTime(createdAt)
	g.RevokedAt = parseTime(revokedAt)
	return g, true, nil
}

func scanAppGrants(rows *sql.Rows) ([]AppGrant, error) {
	var grants []AppGrant
	for rows.Next() {
		var g AppGrant
		var createdAt, revokedAt string
		if err := rows.Scan(&g.ID, &g.MemberDID, &g.AppDID, &g.Domain, &createdAt, &revokedAt); err != nil {
			return nil, fmt.Errorf("scan app grant: %w", err)
		}
		g.CreatedAt = parseTime(createdAt)
		g.RevokedAt = parseTime(revokedAt)
		grants = append(grants, g)
	}
	return grants, rows.Err()
}
