// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
)

// LegacyWebhookWildcardDeliveryScope preserves the meaning of webhook
// wildcard subscriptions created when the only available events were the
// three message-delivery updates. New wildcard subscriptions created after
// this one-time startup migration retain the current all-events meaning. The
// schema-v13 rollback boundary prevents an older binary from later creating
// another ambiguous wildcard that this recorded migration would not revisit.
var LegacyWebhookWildcardDeliveryScope = DataMigration{
	Name:              "2026-08-13-webhook-legacy-wildcard-delivery-scope",
	Description:       "Rewrite pre-member-health webhook wildcards to the original explicit delivery-event scope.",
	RequiredAtStartup: true,
	CountAffected: func(ctx context.Context, _ *Store, tx *sql.Tx) (int, error) {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM webhook_endpoints WHERE event_filter = '*'`).Scan(&count); err != nil {
			return 0, fmt.Errorf("count legacy webhook wildcards: %w", err)
		}
		return count, nil
	},
	Apply: func(ctx context.Context, _ *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		rows, err := tx.QueryContext(ctx, `SELECT id, member_did FROM webhook_endpoints WHERE event_filter = '*' ORDER BY id`)
		if err != nil {
			return 0, fmt.Errorf("select legacy webhook wildcards: %w", err)
		}
		type endpoint struct {
			id  int64
			did string
		}
		var endpoints []endpoint
		for rows.Next() {
			var item endpoint
			if err := rows.Scan(&item.id, &item.did); err != nil {
				rows.Close()
				return 0, fmt.Errorf("scan legacy webhook wildcard: %w", err)
			}
			endpoints = append(endpoints, item)
		}
		if err := rows.Close(); err != nil {
			return 0, fmt.Errorf("close legacy webhook wildcard rows: %w", err)
		}
		if err := rows.Err(); err != nil {
			return 0, fmt.Errorf("iterate legacy webhook wildcards: %w", err)
		}

		applied := 0
		for _, item := range endpoints {
			audit.Row(item.did, "rewrite", fmt.Sprintf("webhook endpoint %d wildcard preserved as delivery-only", item.id))
			result, err := tx.ExecContext(ctx,
				`UPDATE webhook_endpoints SET event_filter = ? WHERE id = ? AND event_filter = '*'`,
				LegacyWebhookDeliveryEventFilter, item.id)
			if err != nil {
				return applied, fmt.Errorf("rewrite legacy webhook wildcard id=%d: %w", item.id, err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return applied, fmt.Errorf("count rewritten legacy webhook wildcard id=%d: %w", item.id, err)
			}
			applied += int(changed)
		}
		return applied, nil
	},
}
