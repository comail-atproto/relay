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

func (s *Store) CreateAlias(ctx context.Context, did, localpart, domain, target string) (Alias, error) {
	if did == "" || domain == "" || target == "" {
		return Alias{}, errors.New("relaystore: CreateAlias: did, domain and target required")
	}
	canonicalTarget, _, err := NormalizeAliasTargets(target)
	if err != nil {
		return Alias{}, err
	}
	target = canonicalTarget
	localpart = strings.ToLower(localpart)
	domain = strings.ToLower(domain)
	if !validAliasLocalpart(localpart) {
		return Alias{}, ErrInvalidAliasLocalpart
	}

	now := time.Now().UTC()
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return Alias{}, fmt.Errorf("create alias begin: %w", err)
	}
	defer tx.Rollback()
	nowStr := formatTime(now)

	// Take the write lock before checking allocation ownership so concurrent
	// claims cannot intervene during restoration.
	restored, restoreErr := scanAlias(tx.QueryRowContext(ctx,
		`UPDATE email_aliases
		 SET target_email = ?, enabled = 1, revoked_at = NULL
		 WHERE did = ? AND alias_localpart = ? AND alias_domain = ? AND revoked_at IS NOT NULL
		 RETURNING `+aliasColumns,
		target, did, localpart, domain,
	))
	if restoreErr == nil {
		var allocationDID, allocationKind, allocationState string
		allocationErr := tx.QueryRowContext(ctx,
			`SELECT claimant_did, kind, state FROM address_allocations WHERE domain = ? AND localpart = ?`,
			domain, localpart,
		).Scan(&allocationDID, &allocationKind, &allocationState)
		switch {
		case errors.Is(allocationErr, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `INSERT INTO address_allocations
				(domain, localpart, claimant_did, kind, state, source, created_at, updated_at)
				VALUES (?, ?, ?, 'alias', 'active', 'direct', ?, ?)`, domain, localpart, did, nowStr, nowStr); err != nil {
				if isUniqueConstraintErr(err) {
					return Alias{}, ErrAliasExists
				}
				return Alias{}, fmt.Errorf("restore alias allocation: %w", err)
			}
		case allocationErr != nil:
			return Alias{}, fmt.Errorf("restore alias allocation lookup: %w", allocationErr)
		case allocationDID == did && allocationKind == "alias" && (allocationState == "active" || allocationState == "released"):
			if _, err := tx.ExecContext(ctx,
				`UPDATE address_allocations SET state = 'active', updated_at = ? WHERE domain = ? AND localpart = ?`,
				nowStr, domain, localpart,
			); err != nil {
				return Alias{}, fmt.Errorf("restore alias allocation state: %w", err)
			}
		case allocationState == "released":
			if _, err := tx.ExecContext(ctx,
				`UPDATE address_allocations
				 SET claimant_did = ?, kind = 'alias', state = 'active', source = 'direct', updated_at = ?
				 WHERE domain = ? AND localpart = ? AND state = 'released'`,
				did, nowStr, domain, localpart,
			); err != nil {
				return Alias{}, fmt.Errorf("restore released alias allocation: %w", err)
			}
		default:
			return Alias{}, ErrAliasExists
		}
		restored, err = readAliasMailState(ctx, tx, restored)
		if err != nil {
			return Alias{}, err
		}
		if err := tx.Commit(); err != nil {
			return Alias{}, fmt.Errorf("restore alias commit: %w", err)
		}
		return restored, nil
	}
	if !errors.Is(restoreErr, sql.ErrNoRows) {
		return Alias{}, fmt.Errorf("restore alias: %w", restoreErr)
	}

	// Released allocations are reusable; conflicting live allocations return ErrAliasExists.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM address_allocations WHERE domain = ? AND localpart = ? AND state = 'released'`,
		domain, localpart,
	); err != nil {
		return Alias{}, fmt.Errorf("create alias clear released allocation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO address_allocations
		(domain, localpart, claimant_did, kind, state, source, created_at, updated_at)
		VALUES (?, ?, ?, 'alias', 'active', 'direct', ?, ?)`, domain, localpart, did, nowStr, nowStr); err != nil {
		if isUniqueConstraintErr(err) {
			return Alias{}, ErrAliasExists
		}
		return Alias{}, fmt.Errorf("create alias allocation: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO email_aliases (did, alias_localpart, alias_domain, target_email, enabled, created_at)
		 VALUES (?, ?, ?, ?, 1, ?)`,
		did, localpart, domain, target, nowStr,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return Alias{}, ErrAliasExists
		}
		return Alias{}, fmt.Errorf("create alias: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Alias{}, fmt.Errorf("create alias id: %w", err)
	}
	if _, err := s.fixtureMailExec(ctx, tx, `INSERT INTO alias_mail_state (alias_id, member_did) VALUES (?, ?)`, id, did); err != nil {
		return Alias{}, fmt.Errorf("create alias mail state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Alias{}, fmt.Errorf("create alias commit: %w", err)
	}
	return Alias{
		ID:          id,
		DID:         did,
		LocalPart:   localpart,
		Domain:      domain,
		TargetEmail: target,
		Enabled:     true,
		CreatedAt:   now,
	}, nil
}

func (s *Store) UpdateAliasTarget(ctx context.Context, did string, id int64, target string) (Alias, error) {
	if did == "" || id <= 0 || target == "" {
		return Alias{}, errors.New("relaystore: UpdateAliasTarget: did, positive id and target required")
	}
	canonicalTarget, _, err := NormalizeAliasTargets(target)
	if err != nil {
		return Alias{}, err
	}
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return Alias{}, err
	}
	defer tx.Rollback()
	row := tx.QueryRowContext(ctx,
		`UPDATE email_aliases SET target_email = ?
		 WHERE id = ? AND did = ? AND enabled = 1 AND revoked_at IS NULL
		 RETURNING `+aliasColumns,
		canonicalTarget, id, did,
	)
	a, err := scanAlias(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Alias{}, ErrAliasNotFound
	}
	if err != nil {
		return Alias{}, fmt.Errorf("update alias target: %w", err)
	}
	a, err = readAliasMailState(ctx, tx, a)
	if err != nil {
		return Alias{}, err
	}
	return a, tx.Commit()
}

func (s *Store) RevokeAlias(ctx context.Context, did string, id int64) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("revoke alias begin: %w", err)
	}
	defer tx.Rollback()

	var localpart, domain string
	err = tx.QueryRowContext(ctx,
		`UPDATE email_aliases SET revoked_at = COALESCE(revoked_at, ?), enabled = 0
		 WHERE id = ? AND did = ?
		 RETURNING alias_localpart, alias_domain`,
		formatTime(time.Now().UTC()), id, did,
	).Scan(&localpart, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAliasNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke alias: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE address_allocations SET state = 'released', updated_at = ?
		 WHERE domain = ? AND localpart = ? AND claimant_did = ? AND kind = 'alias' AND state != 'released'`,
		formatTime(time.Now().UTC()), domain, localpart, did,
	); err != nil {
		return fmt.Errorf("revoke alias allocation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("revoke alias commit: %w", err)
	}
	return nil
}
