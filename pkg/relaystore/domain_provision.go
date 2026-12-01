// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

type DomainSigningKeys struct {
	Selector string
	RSA, Ed  []byte
}

func (s *Store) ProvisionDomain(ctx context.Context, did, domain, claim string, generate func() (DomainSigningKeys, error)) (DomainSigningKeys, error) {
	var keys DomainSigningKeys
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return keys, err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return keys, err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return keys, err
	}
	defer closeAccounts()

	var oldClaim, oldDID string
	err = tx.QueryRowContext(ctx, `SELECT ownership_id,member_did,selector,dkim_rsa_privkey,dkim_ed_privkey
		FROM domain_mail_state WHERE domain=?`, domain).Scan(&oldClaim, &oldDID, &keys.Selector, &keys.RSA, &keys.Ed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	if strings.HasPrefix(oldClaim, "inbox:") {
		return keys, ErrAccountHandoffConflict
	}
	if oldClaim == claim {
		if oldDID != did {
			return keys, ErrAccountHandoffConflict
		}
		keys.RSA, err = s.decryptPrivateDKIM(keys.RSA, domain, "dkim_rsa_privkey")
		if err != nil {
			return keys, err
		}
		keys.Ed, err = s.decryptPrivateDKIM(keys.Ed, domain, "dkim_ed_privkey")
		return keys, err
	}

	var taken bool
	if err := accounts.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM member_domains WHERE domain=?)", domain).Scan(&taken); err != nil {
		return keys, err
	}
	if taken {
		return keys, ErrAccountHandoffConflict
	}
	if _, err := s.readAccountMemberStatus(ctx, accounts, did); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	var token, expires string
	err = accounts.QueryRowContext(ctx, "SELECT token,expires_at FROM pending_enrollments WHERE domain=? AND did=?", domain, did).Scan(&token, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return keys, ErrAccountHandoffConflict
	}
	if err != nil {
		return keys, err
	}
	digest := sha256.Sum256([]byte(token))
	if claim != hex.EncodeToString(digest[:]) || !parseTime(expires).After(time.Now()) {
		return keys, ErrAccountHandoffConflict
	}

	keys, err = generate()
	if err != nil {
		return keys, err
	}
	rsa, err := s.encryptPrivateDKIM(keys.RSA, domain, "dkim_rsa_privkey")
	if err != nil {
		return keys, err
	}
	ed, err := s.encryptPrivateDKIM(keys.Ed, domain, "dkim_ed_privkey")
	if err != nil {
		return keys, err
	}
	// A replacement starts with fresh domain mail state.
	if _, err := tx.ExecContext(ctx, "DELETE FROM domain_mail_state WHERE domain=?", domain); err != nil {
		return keys, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO domain_mail_state (domain,member_did,ownership_id,selector,dkim_rsa_privkey,dkim_ed_privkey)
		VALUES (?,?,?,?,?,?)`, domain, did, claim, keys.Selector, rsa, ed); err != nil {
		return keys, err
	}
	return keys, tx.Commit()
}
