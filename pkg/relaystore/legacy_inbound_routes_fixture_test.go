// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *Store) CreateInboundRoute(ctx context.Context, r *InboundRoute) (int64, error) {
	if r.OwnerDID == "" || r.MatchDomain == "" {
		return 0, errors.New("relaystore: CreateInboundRoute: owner_did and match_domain required")
	}
	if r.MatchLocalpart == "" {
		r.MatchLocalpart = CatchAllLocalpart
	}
	r.MatchLocalpart = strings.ToLower(r.MatchLocalpart)
	r.MatchDomain = strings.ToLower(r.MatchDomain)

	endpoint, err := s.GetInboundWebhookEndpoint(ctx, r.WebhookEndpointID, r.OwnerDID)
	if err != nil {
		return 0, err
	}
	if !endpoint.DisabledAt.IsZero() {
		return 0, ErrInboundWebhookEndpointNotFound
	}

	now := time.Now().UTC()
	row := s.db.QueryRowContext(ctx,
		`UPDATE inbound_routes
		 SET webhook_endpoint_id = ?, enabled = 1, revoked_at = ''
		 WHERE owner_did = ? AND match_localpart = ? AND match_domain = ? AND revoked_at != ''
		 RETURNING `+inboundRouteColumns,
		r.WebhookEndpointID, r.OwnerDID, r.MatchLocalpart, r.MatchDomain,
	)
	restored, restoreErr := scanInboundRoute(row)
	if restoreErr == nil {
		*r = restored
		return restored.ID, nil
	}
	if !errors.Is(restoreErr, sql.ErrNoRows) {
		return 0, fmt.Errorf("restore inbound route: %w", restoreErr)
	}

	res, err := s.execAccountWrite(ctx,
		`INSERT INTO inbound_routes (owner_did, match_localpart, match_domain, webhook_endpoint_id, enabled, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, 1, ?, '')`,
		r.OwnerDID, r.MatchLocalpart, r.MatchDomain, r.WebhookEndpointID, formatTime(now),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return 0, ErrRouteExists
		}
		return 0, fmt.Errorf("create inbound route: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("create inbound route id: %w", err)
	}
	r.ID = id
	r.Enabled = true
	r.CreatedAt = now
	return id, nil
}

func (s *Store) UpdateInboundRouteEndpoint(ctx context.Context, id int64, did string, webhookEndpointID int64) (*InboundRoute, error) {
	if id <= 0 || did == "" || webhookEndpointID <= 0 {
		return nil, ErrRouteNotFound
	}
	endpoint, err := s.GetInboundWebhookEndpoint(ctx, webhookEndpointID, did)
	if err != nil {
		return nil, err
	}
	if !endpoint.DisabledAt.IsZero() {
		return nil, ErrInboundWebhookEndpointNotFound
	}
	row := s.db.QueryRowContext(ctx,
		`UPDATE inbound_routes SET webhook_endpoint_id = ?
		 WHERE id = ? AND owner_did = ? AND enabled = 1 AND revoked_at = ''
		 RETURNING `+inboundRouteColumns,
		webhookEndpointID, id, did,
	)
	r, err := scanInboundRoute(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRouteNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("update inbound route endpoint: %w", err)
	}
	return &r, nil
}

func (s *Store) RevokeInboundRoute(ctx context.Context, id int64, did string) error {
	res, err := s.execAccountWrite(ctx,
		`UPDATE inbound_routes SET revoked_at = ?, enabled = 0
		 WHERE id = ? AND owner_did = ? AND revoked_at = ''`,
		formatTime(time.Now().UTC()), id, did,
	)
	if err != nil {
		return fmt.Errorf("revoke inbound route: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke inbound route rows: %w", err)
	}
	if n == 0 {
		return ErrRouteNotFound
	}
	return nil
}
