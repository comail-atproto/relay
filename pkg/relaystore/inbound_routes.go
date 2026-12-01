// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Store inbound routes separately from email-forwarding aliases. Callers enforce
// active membership and domain ownership; these methods check route and endpoint
// owner scope. Resolution is a storage lookup; the relay authorizes the returned
// owner before accepting delivery.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrRouteExists means the address is already reserved. Only the original owner
// may restore a revoked route; another member cannot take it over.
var ErrRouteExists = errors.New("relaystore: inbound route already exists")

// ErrRouteNotFound gives missing and unowned route IDs the same response.
var ErrRouteNotFound = errors.New("relaystore: inbound route not found")

// InboundRoute binds an incoming address to a member-owned inbound webhook endpoint.
type InboundRoute struct {
	ID       int64
	OwnerDID string
	// Creation lowercases both address parts. An empty localpart defaults to
	// CatchAllLocalpart ("*"), used when no active exact route matches.
	MatchLocalpart string
	MatchDomain    string
	// WebhookEndpointID must reference an endpoint owned by the route owner.
	WebhookEndpointID int64
	// Enabled must be true for this row to resolve.
	Enabled   bool
	CreatedAt time.Time
	// RevokedAt is zero for an unrevoked row.
	RevokedAt time.Time
}

func (r InboundRoute) Revoked() bool { return !r.RevokedAt.IsZero() }

const inboundRouteColumns = `id, owner_did, match_localpart, match_domain, webhook_endpoint_id, enabled, created_at, revoked_at`

func scanInboundRoute(sc scanner) (InboundRoute, error) {
	var r InboundRoute
	var enabled int
	var createdAt, revokedAt string
	if err := sc.Scan(&r.ID, &r.OwnerDID, &r.MatchLocalpart, &r.MatchDomain,
		&r.WebhookEndpointID, &enabled, &createdAt, &revokedAt); err != nil {
		return InboundRoute{}, err
	}
	r.Enabled = enabled != 0
	r.CreatedAt = parseTime(createdAt)
	r.RevokedAt = parseTime(revokedAt)
	return r, nil
}

// ListInboundRoutesByMember returns all of the member's routes, including revoked
// and disabled rows, ordered by creation time descending.
func (s *Store) ListInboundRoutesByMember(ctx context.Context, did string) ([]*InboundRoute, error) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT `+inboundRouteColumns+` FROM inbound_routes WHERE owner_did = ? ORDER BY created_at DESC`, did,
	)
	if err != nil {
		return nil, fmt.Errorf("list inbound routes: %w", err)
	}
	defer rows.Close()
	var out []*InboundRoute
	for rows.Next() {
		r, err := scanInboundRoute(rows)
		if err != nil {
			return nil, fmt.Errorf("scan inbound route: %w", err)
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// GetInboundRoute scopes the ID to did; missing and unowned rows return ErrRouteNotFound.
func (s *Store) GetInboundRoute(ctx context.Context, id int64, did string) (*InboundRoute, error) {
	row := s.accountsDB.QueryRowContext(ctx,
		`SELECT `+inboundRouteColumns+` FROM inbound_routes WHERE id = ? AND owner_did = ?`,
		id, did,
	)
	r, err := scanInboundRoute(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRouteNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get inbound route: %w", err)
	}
	return &r, nil
}

// The worker rechecks the exact binding before HTTP delivery.
func inboundRouteBounceTarget(ctx context.Context, accounts rowQuerier, id int64) (owner string, endpointID int64, active bool, err error) {
	err = accounts.QueryRowContext(ctx, `SELECT owner_did, webhook_endpoint_id, enabled = 1 AND revoked_at = ''
		FROM inbound_routes WHERE id = ?`, id).Scan(&owner, &endpointID, &active)
	return owner, endpointID, active, err
}

// ResolveInboundRoute lowercases the address and tries an active exact match,
// then an active "*" route on the same domain. An inactive exact row does not block
// catch-all fallback. If neither lookup finds an active row, return a zero route
// with found=false without revealing revoked or disabled rows. Query errors also
// return found=false. Callers authorize delivery using the returned owner DID.
func (s *Store) ResolveInboundRoute(ctx context.Context, localpart, domain string) (InboundRoute, bool, error) {
	localpart = strings.ToLower(localpart)
	domain = strings.ToLower(domain)
	row := s.accountsDB.QueryRowContext(ctx,
		`SELECT `+inboundRouteColumns+` FROM inbound_routes
		 WHERE match_localpart = ? AND match_domain = ? AND enabled = 1 AND revoked_at = ''`,
		localpart, domain,
	)
	r, err := scanInboundRoute(row)
	if err == nil {
		return r, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return InboundRoute{}, false, fmt.Errorf("resolve inbound route: %w", err)
	}
	// A "*" lookup already tried the catch-all, so do not query it again.
	if localpart == CatchAllLocalpart {
		return InboundRoute{}, false, nil
	}
	catchRow := s.accountsDB.QueryRowContext(ctx,
		`SELECT `+inboundRouteColumns+` FROM inbound_routes
		 WHERE match_localpart = ? AND match_domain = ? AND enabled = 1 AND revoked_at = ''`,
		CatchAllLocalpart, domain,
	)
	cr, err := scanInboundRoute(catchRow)
	if errors.Is(err, sql.ErrNoRows) {
		return InboundRoute{}, false, nil
	}
	if err != nil {
		return InboundRoute{}, false, fmt.Errorf("resolve catch-all inbound route: %w", err)
	}
	return cr, true, nil
}
