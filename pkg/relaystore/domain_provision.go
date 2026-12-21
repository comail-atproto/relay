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

	var oldClaim, oldDID, inboxClaim string
	err = tx.QueryRowContext(ctx, `SELECT ownership_id,member_did,inbox_claim_id,selector,dkim_rsa_privkey,dkim_ed_privkey
		FROM domain_mail_state WHERE domain=?`, domain).Scan(&oldClaim, &oldDID, &inboxClaim, &keys.Selector, &keys.RSA, &keys.Ed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	if oldDID != did && (strings.HasPrefix(oldClaim, "inbox:") || inboxClaim != "") {
		return keys, ErrAccountHandoffConflict
	}
	if oldClaim == claim {
		if oldDID != did {
			return keys, ErrAccountHandoffConflict
		}
		return s.reuseDomainSigningKeys(keys, domain)
	}

	var buildersOwnership, buildersDID, buildersDeleting string
	accountErr := accounts.QueryRowContext(ctx, `SELECT ownership_id,did,deletion_operation_id FROM member_domains WHERE domain=?`, domain).
		Scan(&buildersOwnership, &buildersDID, &buildersDeleting)
	if accountErr != nil && !errors.Is(accountErr, sql.ErrNoRows) {
		return keys, accountErr
	}
	if accountErr == nil {
		// Accounts committed a Builders enrollment. Share the row only when it
		// is this owner's active enrollment for this claim and Inbox still
		// holds the domain; otherwise the domain belongs to someone else.
		if buildersDID != did || buildersDeleting != "" || inboxClaim == "" || oldDID != did || claim != buildersOwnership {
			return keys, ErrAccountHandoffConflict
		}
		if keys, err = s.reuseDomainSigningKeys(keys, domain); err != nil {
			return keys, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_mail_state SET ownership_id=? WHERE domain=?`, buildersOwnership, domain); err != nil {
			return keys, err
		}
		return keys, tx.Commit()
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

	if oldDID == did && inboxClaim != "" {
		// Inbox still holds this domain. Give the row the Builders ownership
		// that Accounts is about to commit, but keep the Inbox claim and the
		// existing keys. Testing the claim instead of the ownership prefix also
		// protects a retry after an abandoned Builders enrollment.
		if keys, err = s.reuseDomainSigningKeys(keys, domain); err != nil {
			return keys, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_mail_state SET ownership_id=? WHERE domain=?`, claim, domain); err != nil {
			return keys, err
		}
		return keys, tx.Commit()
	}
	if strings.HasPrefix(oldClaim, "inbox:") {
		// The same owner already signs this domain for Inbox. Keep that active
		// key set so neither product's published DKIM selector changes.
		if keys, err = s.reuseDomainSigningKeys(keys, domain); err != nil {
			return keys, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_mail_state SET ownership_id=? WHERE domain=?`, claim, domain); err != nil {
			return keys, err
		}
		return keys, tx.Commit()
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

// reuseDomainSigningKeys returns the stored key set without rotating it.
func (s *Store) reuseDomainSigningKeys(keys DomainSigningKeys, domain string) (DomainSigningKeys, error) {
	var err error
	keys.RSA, err = s.decryptPrivateDKIM(keys.RSA, domain, "dkim_rsa_privkey")
	if err != nil {
		return keys, err
	}
	keys.Ed, err = s.decryptPrivateDKIM(keys.Ed, domain, "dkim_ed_privkey")
	return keys, err
}
