// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

type OperatorRoleEntry struct {
	DID       string
	Role      string
	CreatedAt time.Time
	CreatedBy string // DID of the admin who granted it; "bootstrap" for sops seeds
}

func (s *Store) GrantOperatorRole(ctx context.Context, did, role, actor string) error {
	if did == "" || role == "" {
		return fmt.Errorf("grant operator role: did and role required")
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO operator_roles (did, role, created_at, created_by)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(did) DO UPDATE SET
			role = excluded.role,
			created_at = excluded.created_at,
			created_by = excluded.created_by`,
		did, role, now, actor,
	); err != nil {
		return fmt.Errorf("insert operator role: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO operator_role_audit (did, action, role, actor, created_at)
		 VALUES (?, 'grant', ?, ?, ?)`,
		did, role, actor, now,
	); err != nil {
		return fmt.Errorf("insert role audit: %w", err)
	}
	return tx.Commit()
}

func (s *Store) RevokeOperatorRole(ctx context.Context, did, actor string) error {
	if did == "" {
		return fmt.Errorf("revoke operator role: did required")
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM operator_roles WHERE did = ?`, did); err != nil {
		return fmt.Errorf("delete operator role: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO operator_role_audit (did, action, role, actor, created_at)
		 VALUES (?, 'revoke', '', ?, ?)`,
		did, actor, now,
	); err != nil {
		return fmt.Errorf("insert role audit: %w", err)
	}
	return tx.Commit()
}

func (s *Store) ListOperatorRoles(ctx context.Context) ([]OperatorRoleEntry, error) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT did, role, created_at, created_by FROM operator_roles ORDER BY did`,
	)
	if err != nil {
		return nil, fmt.Errorf("list operator roles: %w", err)
	}
	defer rows.Close()
	var out []OperatorRoleEntry
	for rows.Next() {
		var e OperatorRoleEntry
		var createdAt string
		if err := rows.Scan(&e.DID, &e.Role, &createdAt, &e.CreatedBy); err != nil {
			return nil, fmt.Errorf("scan operator role: %w", err)
		}
		e.CreatedAt = parseTime(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) SeedOperatorRoles(ctx context.Context, bootstrap map[string]string) (int, error) {
	if len(bootstrap) == 0 {
		return 0, nil
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	seeded := 0
	for did, role := range bootstrap {
		if did == "" || role == "" {
			return 0, fmt.Errorf("seed operator roles: did and role required")
		}
		revoked, err := operatorRoleRevokedTx(ctx, tx, did)
		if err != nil {
			return 0, fmt.Errorf("seed operator role %s: %w", did, err)
		}
		if revoked {
			continue
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO operator_roles (did, role, created_at, created_by)
			 VALUES (?, ?, ?, 'bootstrap')
			 ON CONFLICT(did) DO NOTHING`,
			did, role, now,
		)
		if err != nil {
			return 0, fmt.Errorf("seed operator role %s: %w", did, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			seeded++
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO operator_role_audit (did, action, role, actor, created_at)
				 VALUES (?, 'grant', ?, 'bootstrap', ?)`,
				did, role, now,
			); err != nil {
				return 0, fmt.Errorf("seed audit %s: %w", did, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	s.warnStaleBootstrapGrants(ctx, bootstrap)
	return seeded, nil
}

func (s *Store) warnStaleBootstrapGrants(ctx context.Context, bootstrap map[string]string) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT did, role, created_at FROM operator_roles
		 WHERE created_by = 'bootstrap' ORDER BY did`,
	)
	if err != nil {
		log.Printf("relaystore.operator_bootstrap.stale_grant_check_error: %v", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var did, role, createdAt string
		if err := rows.Scan(&did, &role, &createdAt); err != nil {
			log.Printf("relaystore.operator_bootstrap.stale_grant_check_error: %v", err)
			return
		}
		if _, listed := bootstrap[did]; listed {
			continue
		}
		log.Printf("relaystore.operator_bootstrap.stale_grant: did=%s role=%s seeded_at=%s (not in bootstrap list; still granted — revoke explicitly if intended)",
			loghash.ForLog(did), role, createdAt)
	}
	if err := rows.Err(); err != nil {
		log.Printf("relaystore.operator_bootstrap.stale_grant_check_error: %v", err)
	}
}

func operatorRoleRevokedTx(ctx context.Context, tx *sql.Tx, did string) (bool, error) {
	var action string
	err := tx.QueryRowContext(ctx,
		`SELECT action FROM operator_role_audit WHERE did = ? ORDER BY id DESC LIMIT 1`,
		did,
	).Scan(&action)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("latest role audit: %w", err)
	}
	return action == "revoke", nil
}
