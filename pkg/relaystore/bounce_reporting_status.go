// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
)

// BounceReportingStatus separates account opt-in from endpoint delivery health.
type BounceReportingStatus struct {
	Enabled      bool                         `json:"enabled"`
	CanManage    bool                         `json:"canManage"`
	OptedIn      bool                         `json:"optedIn"`
	CanDisable   bool                         `json:"canDisable"`
	Reason       string                       `json:"reason,omitempty"`
	Configured   bool                         `json:"configured"`
	ExpiresAt    string                       `json:"expiresAt,omitempty"`
	Destinations []BounceReportingDestination `json:"destinations"`
	LatestReport *BounceReportDelivery        `json:"latestReport,omitempty"`
}

type BounceReportingDestination struct {
	Domain string `json:"domain"`
	Match  string `json:"match"`
	URL    string `json:"url"`
}

type BounceReportDelivery struct {
	Status      string `json:"status"`
	Attempts    int    `json:"attempts"`
	CreatedAt   string `json:"createdAt"`
	DeliveredAt string `json:"deliveredAt,omitempty"`
}

// LatestApplicationBounceDelivery selects only the owner's application reports.
// It deliberately omits payloads, envelope addresses and endpoint credentials.
func (s *Store) LatestApplicationBounceDelivery(ctx context.Context, did string) (*BounceReportDelivery, error) {
	if did == "" {
		return nil, nil
	}
	var report BounceReportDelivery
	err := s.db.QueryRowContext(ctx, `SELECT d.status, d.attempts, d.created_at, d.delivered_at
		FROM inbound_webhook_deliveries d
		JOIN inbound_webhook_endpoints e ON e.id = d.endpoint_id
		WHERE e.owner_did = ? AND d.application_bounce = 1
		ORDER BY d.created_at DESC, d.id DESC LIMIT 1`, did).
		Scan(&report.Status, &report.Attempts, &report.CreatedAt, &report.DeliveredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &report, err
}
