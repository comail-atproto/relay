// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *Store) InsertAPIKey(ctx context.Context, k *APIKey) error {
	if k == nil {
		return errors.New("relaystore: InsertAPIKey: nil key")
	}
	if k.ID == "" || k.MemberDID == "" || len(k.KeyHash) == 0 {
		return errors.New("relaystore: InsertAPIKey: id, member_did and key_hash required")
	}
	created := k.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err := s.execAccountWrite(ctx,
		`INSERT INTO api_keys (id, member_did, key_hash, name, scope_domain, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		k.ID, k.MemberDID, k.KeyHash, k.Name, k.ScopeDomain, formatTime(created),
	)
	if err != nil {
		return fmt.Errorf("insert api key: %w", err)
	}
	return nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, did, id string) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("revoke api key begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var scopeDomain string
	var keyHash []byte
	err = tx.QueryRowContext(ctx,
		`SELECT scope_domain, key_hash FROM api_keys WHERE id = ? AND member_did = ? AND revoked_at = ''`,
		id, did,
	).Scan(&scopeDomain, &keyHash)
	if err == sql.ErrNoRows {
		return ErrAPIKeyNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke api key lookup: %w", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND member_did = ? AND revoked_at = ''`,
		formatTime(time.Now().UTC()), id, did,
	); err != nil {
		return fmt.Errorf("revoke api key: %w", err)
	}

	// Disable a matching legacy copy without changing separately minted keys.
	if scopeDomain != "" {
		var legacyHash []byte
		lerr := tx.QueryRowContext(ctx,
			`SELECT api_key_hash FROM member_domains WHERE domain = ? AND did = ?`,
			scopeDomain, did,
		).Scan(&legacyHash)
		if lerr == nil && bytes.Equal(legacyHash, keyHash) {
			dead := make([]byte, 60)
			if _, rerr := rand.Read(dead); rerr != nil {
				return fmt.Errorf("revoke api key: mint dead hash: %w", rerr)
			}
			if _, uerr := tx.ExecContext(ctx,
				`UPDATE member_domains SET api_key_hash = ? WHERE domain = ? AND did = ?`,
				dead, scopeDomain, did,
			); uerr != nil {
				return fmt.Errorf("revoke api key: disable legacy hash: %w", uerr)
			}
		} else if lerr != nil && lerr != sql.ErrNoRows {
			return fmt.Errorf("revoke api key: legacy hash lookup: %w", lerr)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("revoke api key commit: %w", err)
	}
	return nil
}
