// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Encrypt legacy webhook HMAC signing secrets; plaintext database copies would
// allow forged delivery events. Runtime accessors support encrypted secrets and
// legacy plaintext, and this pass skips empty and already encrypted values.
//
// Without piiKey, the framework records a zero-row pass. Configuring the key later
// does not automatically rerun a migration already recorded in data_migrations.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

// WebhookSecretEncrypt encrypts legacy webhook secrets with piiKey.
// Per-row encryption failures are audited and skipped; SQL errors abort the pass.
var WebhookSecretEncrypt = DataMigration{
	Name:        "2026-05-25-webhook-secret-encrypt",
	Description: "Encrypt webhook_endpoints.secret (per-endpoint HMAC signing key) at rest under RELAY_PII_KEY. Chainlink #824 — closes the plaintext-secret leak in the relay SQLite.",
	CountCap:    100_000,

	CountAffected: func(ctx context.Context, s *Store, tx *sql.Tx) (int, error) {
		if len(s.piiKey) == 0 {
			return 0, nil
		}
		ok, err := columnExists(ctx, tx, "webhook_endpoints", "secret")
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, nil
		}
		var n int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM webhook_endpoints WHERE secret != '' AND secret NOT LIKE ?`,
			piiPrefix+"%",
		).Scan(&n); err != nil {
			return 0, fmt.Errorf("webhook-secret count: %w", err)
		}
		return n, nil
	},

	Apply: func(ctx context.Context, s *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		if len(s.piiKey) == 0 {
			return 0, nil
		}
		ok, err := columnExists(ctx, tx, "webhook_endpoints", "secret")
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, nil
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT id, member_did, secret FROM webhook_endpoints WHERE secret != '' AND secret NOT LIKE ?`,
			piiPrefix+"%",
		)
		if err != nil {
			return 0, fmt.Errorf("webhook-secret select: %w", err)
		}
		type row struct {
			id     int64
			did    string
			secret string
		}
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.did, &r.secret); err != nil {
				rows.Close()
				return 0, fmt.Errorf("webhook-secret scan: %w", err)
			}
			batch = append(batch, r)
		}
		if cerr := rows.Close(); cerr != nil {
			return 0, fmt.Errorf("webhook-secret rows close: %w", cerr)
		}
		if rerr := rows.Err(); rerr != nil {
			return 0, fmt.Errorf("webhook-secret rows err: %w", rerr)
		}

		var applied int
		for _, r := range batch {
			enc, err := s.encryptPrivateText(r.secret, "webhook_endpoints", "secret", strconv.FormatInt(r.id, 10))
			if err != nil {
				audit.Row(r.did, "skip", fmt.Sprintf("encrypt webhook_endpoints.secret id=%d failed: %s", r.id, err))
				continue
			}
			// Require ciphertext before writing. Audit row identities, never secret values.
			if len(enc) < len(piiPrefix) || enc[:len(piiPrefix)] != piiPrefix {
				audit.Row(r.did, "skip", fmt.Sprintf("webhook_endpoints.secret id=%d encrypt returned non-ciphertext", r.id))
				continue
			}
			// Match the value read so a rotated secret is not overwritten.
			res, err := tx.ExecContext(ctx,
				`UPDATE webhook_endpoints SET secret = ? WHERE id = ? AND secret = ?`,
				enc, r.id, r.secret,
			)
			if err != nil {
				return applied, fmt.Errorf("webhook-secret update id=%d: %w", r.id, err)
			}
			n, err := res.RowsAffected()
			if err != nil {
				return applied, fmt.Errorf("webhook-secret rows-affected id=%d: %w", r.id, err)
			}
			if n > 0 {
				audit.Row(r.did, "encrypt", fmt.Sprintf("webhook_endpoints.secret id=%d", r.id))
				applied++
			}
		}
		return applied, nil
	},
}
