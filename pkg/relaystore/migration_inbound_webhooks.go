// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Inbound webhook tables are created independently of behavior flags. Registration
// and delivery check the member's InboundApps flag at request time.
//
// Accessors encrypt endpoint secrets and static headers when piiKey is configured;
// delivery payloads remain raw email. This schema migration does not rewrite rows.

import (
	"context"
	"database/sql"
	"fmt"
)

const inboundWebhooksSchemaSQL = `
CREATE TABLE IF NOT EXISTS inbound_webhook_endpoints (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_did       TEXT NOT NULL,
	url             TEXT NOT NULL,
	hmac_secret     TEXT NOT NULL,
	payload_mode    TEXT NOT NULL DEFAULT 'raw',
	static_headers  TEXT NOT NULL DEFAULT '',
	created_at      TEXT NOT NULL,
	disabled_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_inbound_webhook_endpoints_did ON inbound_webhook_endpoints(owner_did);

CREATE TABLE IF NOT EXISTS inbound_webhook_deliveries (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	endpoint_id      INTEGER NOT NULL REFERENCES inbound_webhook_endpoints(id),
	alias_id         INTEGER,
	payload          BLOB NOT NULL,
	envelope_from    TEXT NOT NULL DEFAULT '',
	envelope_to      TEXT NOT NULL DEFAULT '',
	auth_results     TEXT NOT NULL DEFAULT '',
	attempts         INTEGER NOT NULL DEFAULT 0,
	next_attempt_at  TEXT NOT NULL,
	status           TEXT NOT NULL DEFAULT 'queued',
	created_at       TEXT NOT NULL,
	delivered_at     TEXT NOT NULL DEFAULT '',
	application_bounce INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_inbound_webhook_deliveries_due
	ON inbound_webhook_deliveries(next_attempt_at)
	WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_inbound_webhook_deliveries_endpoint
	ON inbound_webhook_deliveries(endpoint_id, created_at DESC);
`

// InboundWebhooksSchema creates the endpoint and delivery tables.
var InboundWebhooksSchema = DataMigration{
	Name:        "2026-07-08-inbound-webhooks-schema",
	Description: "Create inbound_webhook_endpoints + inbound_webhook_deliveries tables for inbound webhook delivery.",

	CountAffected: func(ctx context.Context, _ *Store, tx *sql.Tx) (int, error) {
		var n int
		err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'inbound_webhook_endpoints'`,
		).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("inbound-webhooks schema count: %w", err)
		}
		if n == 0 {
			return 1, nil
		}
		return 0, nil
	},

	Apply: func(ctx context.Context, _ *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		audit.Row("", "create-tables", "inbound_webhook_endpoints + inbound_webhook_deliveries")
		if _, err := tx.ExecContext(ctx, inboundWebhooksSchemaSQL); err != nil {
			return 0, fmt.Errorf("inbound-webhooks schema create: %w", err)
		}
		return 1, nil
	},
}
