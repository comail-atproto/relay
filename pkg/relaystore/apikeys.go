// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// The api_keys table stores account-owned credentials with bcrypt hashes,
// names, domain scope and revocation timestamps. Empty scope_domain allows
// all domains owned by the account; callers choose the scope. Plaintext keys
// are never stored. The legacy member_domains.api_key_hash remains an
// authentication fallback; revocation must disable a matching legacy copy.

// APIKey is one account-owned API credential row.
type APIKey struct {
	ID        string
	MemberDID string
	KeyHash   []byte
	Name      string
	// ScopeDomain limits the sender domain. Empty scope permits all domains
	// owned by the account.
	ScopeDomain string
	CreatedAt   time.Time
	LastUsedAt  time.Time
	// RevokedAt is the soft-delete tombstone. Zero time means active.
	RevokedAt time.Time
}

// AllDomains reports whether the key is scoped to every domain the owning
// account holds (empty scope_domain), rather than a single domain.
func (k APIKey) AllDomains() bool { return k.ScopeDomain == "" }

// Revoked reports whether the key has been soft-deleted.
func (k APIKey) Revoked() bool { return !k.RevokedAt.IsZero() }

// ErrAPIKeyNotFound covers missing, revoked and cross-DID keys so callers
// can return the same response without revealing key ownership.
var ErrAPIKeyNotFound = errors.New("relaystore: api key not found")

// ListAPIKeys returns a member's keys, including revoked history, ordered
// by created_at ASC, id ASC. ListActiveAPIKeys excludes revoked rows.
func (s *Store) ListAPIKeys(ctx context.Context, did string) ([]APIKey, error) {
	return s.listAPIKeys(ctx, did, false)
}

// ListActiveAPIKeys returns a member's non-revoked keys for authentication.
func (s *Store) ListActiveAPIKeys(ctx context.Context, did string) ([]APIKey, error) {
	return s.listAPIKeys(ctx, did, true)
}

func (s *Store) listAPIKeys(ctx context.Context, did string, activeOnly bool) ([]APIKey, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT id, member_did, key_hash, name, scope_domain, created_at, revoked_at
		 FROM api_keys WHERE member_did = ? AND (NOT ? OR revoked_at = '') ORDER BY created_at ASC, id ASC`, did, activeOnly,
	)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()
	var keys []APIKey
	var ids []string
	for rows.Next() {
		var k APIKey
		var createdAt, revokedAt string
		if err := rows.Scan(&k.ID, &k.MemberDID, &k.KeyHash, &k.Name, &k.ScopeDomain, &createdAt, &revokedAt); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		k.CreatedAt = parseTime(createdAt)
		k.RevokedAt = parseTime(revokedAt)
		keys = append(keys, k)
		ids = append(ids, k.ID)
	}
	if err := rows.Err(); err != nil || len(keys) == 0 {
		return keys, err
	}
	mail, err := tx.QueryContext(ctx, `SELECT ids.key, ms.last_used_at
		FROM json_each(?) ids JOIN api_key_mail_state ms ON ms.key_id = ids.value WHERE ms.member_did = ?`, sqlIDs(ids), did)
	if err != nil {
		return nil, err
	}
	defer mail.Close()
	for mail.Next() {
		var idx int
		var stamp string
		if err := mail.Scan(&idx, &stamp); err != nil {
			return nil, err
		}
		keys[idx].LastUsedAt = parseTime(stamp)
	}
	return keys, mail.Err()
}

// UpdateAPIKeyLastUsed stamps an active key's last_used_at. Revoked or missing
// keys return ErrAPIKeyNotFound. Authentication callers treat errors as best
// effort so timestamp updates do not block delivery.
func (s *Store) UpdateAPIKeyLastUsed(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock before checking the credential so revocation and erasure cannot race the write.
	if _, err := tx.ExecContext(ctx, `UPDATE api_key_mail_state SET last_used_at = last_used_at WHERE 0`); err != nil {
		return err
	}
	var did string
	accounts := s.accountsDB
	query := `SELECT member_did FROM api_keys WHERE id = ? AND revoked_at = ''`
	query += ` AND EXISTS (SELECT 1 FROM members m WHERE m.did=member_did AND NOT ` + memberDeletionCondition + `)
		AND (scope_domain='' OR EXISTS (SELECT 1 FROM member_domains d WHERE d.domain=scope_domain AND d.did=member_did AND d.deletion_operation_id=''))`
	err = accounts.QueryRowContext(ctx, query, id).Scan(&did)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAPIKeyNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO api_key_mail_state (key_id, member_did, last_used_at) VALUES (?, ?, ?)
		 ON CONFLICT (key_id) DO UPDATE SET last_used_at = excluded.last_used_at, member_did = excluded.member_did`,
		id, did, formatTime(time.Now().UTC()),
	)
	if err != nil {
		return fmt.Errorf("update api key last_used_at: %w", err)
	}
	return tx.Commit()
}

// CountActiveAPIKeysForDomain counts active keys scoped to the given domain
// for did. All-domains keys are excluded when domain is nonempty.
func (s *Store) CountActiveAPIKeysForDomain(ctx context.Context, did, domain string) (int, error) {
	var n int
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM api_keys WHERE member_did = ? AND scope_domain = ? AND revoked_at = ''`,
		did, domain,
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count active api keys for domain: %w", err)
	}
	return n, nil
}

func NewAPIKeyID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("relaystore: mint api key id: %w", err)
	}
	return "ak_" + hex.EncodeToString(b[:]), nil
}
