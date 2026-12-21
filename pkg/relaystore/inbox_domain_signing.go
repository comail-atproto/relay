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

// ProvisionInboxDomain stores keys for an Inbox-verified domain claim. The
// caller must authenticate Inbox and verify its current domain authority.
func (s *Store) ProvisionInboxDomain(ctx context.Context, did, domain, claim string, generate func() (DomainSigningKeys, error)) (DomainSigningKeys, error) {
	var keys DomainSigningKeys
	if did == "" || domain == "" || claim == "" || strings.Contains(claim, ":") || generate == nil {
		return keys, ErrAccountHandoffConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return keys, err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return keys, err
	}
	// Commit the rollback fence with the claim, never on an unused deployment.
	if err := recordSchemaVersion(tx, InboxSigningSchemaVersion, "Protect shared Inbox signing keys", ""); err != nil {
		return keys, err
	}
	var owner, oldClaim, inboxClaim string
	err = tx.QueryRowContext(ctx, `SELECT member_did, ownership_id, inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&owner, &oldClaim, &inboxClaim)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	accounts, closeAccounts, errAccounts := s.accountSnapshot(ctx)
	if errAccounts != nil {
		return keys, errAccounts
	}
	defer closeAccounts()
	if _, err := s.readAccountMemberStatus(ctx, accounts, did); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	var buildersOwner, ownershipID, deleting string
	accountErr := accounts.QueryRowContext(ctx, `SELECT did,ownership_id,deletion_operation_id FROM member_domains WHERE domain=?`, domain).Scan(&buildersOwner, &ownershipID, &deleting)
	if accountErr != nil && !errors.Is(accountErr, sql.ErrNoRows) {
		return keys, accountErr
	}
	if accountErr == nil && (buildersOwner != did || deleting != "") {
		return keys, ErrAccountHandoffConflict
	}
	if err == nil {
		if owner != did || inboxClaim != "" && inboxClaim != claim {
			return keys, ErrAccountHandoffConflict
		}
		if oldClaim != "inbox:"+claim {
			// An abandoned Builders enrollment may have rewritten the
			// ownership without an Accounts row. Re-provisioning the claim
			// Inbox already holds must still succeed.
			if accountErr == nil {
				if oldClaim != ownershipID {
					return keys, ErrAccountHandoffConflict
				}
			} else if inboxClaim != claim {
				return keys, ErrAccountHandoffConflict
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_mail_state SET inbox_claim_id=? WHERE domain=?`, claim, domain); err != nil {
			return keys, err
		}
		keys, err = s.inboxDomainSigningKeys(ctx, tx, did, domain, claim)
		if err != nil {
			return keys, err
		}
		return keys, tx.Commit()
	}
	if accountErr == nil {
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
	if _, err = tx.ExecContext(ctx, `INSERT INTO domain_mail_state (domain, member_did, ownership_id, selector, dkim_rsa_privkey, dkim_ed_privkey, inbox_claim_id, warm_start_at) VALUES (?,?,?,?,?,?,?,?)`, domain, did, "inbox:"+claim, keys.Selector, rsa, ed, claim, formatTime(time.Now().UTC())); err != nil {
		return keys, err
	}
	return keys, tx.Commit()
}

func (s *Store) GetInboxDomainSigningKeys(ctx context.Context, did, domain, claim string) (DomainSigningKeys, error) {
	var ownership string
	err := s.db.QueryRowContext(ctx, `SELECT ownership_id FROM domain_mail_state WHERE domain=? AND member_did=? AND inbox_claim_id=? AND inbox_claim_id<>''`, domain, did, claim).Scan(&ownership)
	if err != nil {
		return DomainSigningKeys{}, err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return DomainSigningKeys{}, err
	}
	defer closeAccounts()
	matches, err := inboxClaimEnrollmentMatches(ctx, accounts, did, domain, ownership)
	if err != nil {
		return DomainSigningKeys{}, err
	}
	if !matches {
		return DomainSigningKeys{}, sql.ErrNoRows
	}
	return s.inboxDomainSigningKeys(ctx, s.db, did, domain, claim)
}

// inboxClaimEnrollmentMatches reports whether an active Inbox claim still owns
// the signing row. An absent member_domains row means a Builders enrollment is
// in flight or was abandoned, so the Inbox claim keeps the keys.
func inboxClaimEnrollmentMatches(ctx context.Context, accounts sqlReader, did, domain, ownership string) (bool, error) {
	var accountOwner, accountOwnership, deletion string
	err := accounts.QueryRowContext(ctx, `SELECT did,ownership_id,deletion_operation_id FROM member_domains WHERE domain=?`, domain).
		Scan(&accountOwner, &accountOwnership, &deletion)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return accountOwner == did && deletion == "" && ownership == accountOwnership, nil
}

func (s *Store) inboxDomainSigningKeys(ctx context.Context, db rowQuerier, did, domain, claim string) (DomainSigningKeys, error) {
	return s.readDomainSigningKeys(ctx, db, domain, `SELECT selector,dkim_rsa_privkey,dkim_ed_privkey
		FROM domain_mail_state WHERE domain=? AND member_did=? AND inbox_claim_id=? AND inbox_claim_id<>''`, domain, did, claim)
}

func (s *Store) readDomainSigningKeys(ctx context.Context, db rowQuerier, domain, query string, args ...any) (DomainSigningKeys, error) {
	var keys DomainSigningKeys
	err := db.QueryRowContext(ctx, query, args...).Scan(&keys.Selector, &keys.RSA, &keys.Ed)
	if err != nil {
		return keys, err
	}
	keys.RSA, err = s.decryptPrivateDKIM(keys.RSA, domain, "dkim_rsa_privkey")
	if err != nil {
		return keys, err
	}
	keys.Ed, err = s.decryptPrivateDKIM(keys.Ed, domain, "dkim_ed_privkey")
	return keys, err
}

// ReleaseInboxDomain removes one Inbox claim without changing Builders keys.
// A stale release cannot detach a later enrollment.
func (s *Store) ReleaseInboxDomain(ctx context.Context, did, domain, claim string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	var owner, ownership, current string
	err = tx.QueryRowContext(ctx, `SELECT member_did,ownership_id,inbox_claim_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&owner, &ownership, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if owner != did || current != "" && current != claim {
		return ErrAccountHandoffConflict
	}
	if current == "" && !strings.HasPrefix(ownership, "inbox:") {
		// Nothing Inbox-related is left to release; keep the Builders row.
		return nil
	}
	// Builders may own the same domain. Only its active enrollment keeps the
	// shared key set alive when the Inbox claim is retiring.
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return err
	}
	defer closeAccounts()
	var buildersOwnership string
	accountErr := accounts.QueryRowContext(ctx, `SELECT ownership_id FROM member_domains WHERE domain=? AND did=? AND deletion_operation_id=''`, domain, did).Scan(&buildersOwnership)
	if accountErr != nil && !errors.Is(accountErr, sql.ErrNoRows) {
		return accountErr
	}
	// An unexpired enrollment claim means a Builders commit may still be in
	// flight. Keep the row so that commit does not lose the shared keys.
	var pendingToken, pendingExpires string
	pendingErr := accounts.QueryRowContext(ctx, `SELECT token,expires_at FROM pending_enrollments WHERE did=? AND domain=?`, did, domain).Scan(&pendingToken, &pendingExpires)
	if pendingErr != nil && !errors.Is(pendingErr, sql.ErrNoRows) {
		return pendingErr
	}
	pendingClaim := ""
	if pendingErr == nil && parseTime(pendingExpires).After(time.Now()) {
		digest := sha256.Sum256([]byte(pendingToken))
		pendingClaim = hex.EncodeToString(digest[:])
	}
	if accountErr == nil {
		_, err = tx.ExecContext(ctx, `UPDATE domain_mail_state SET ownership_id=?, inbox_claim_id='' WHERE domain=?`, buildersOwnership, domain)
	} else if pendingClaim != "" && pendingClaim == ownership {
		_, err = tx.ExecContext(ctx, `UPDATE domain_mail_state SET inbox_claim_id='' WHERE domain=?`, domain)
	} else {
		// No committed or in-flight Builders enrollment needs the keys. Drop
		// the row so a later Inbox claim can enroll.
		_, err = tx.ExecContext(ctx, `DELETE FROM domain_mail_state WHERE domain=?`, domain)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateInboxDomainClaims() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var inboxClaimColumn bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('domain_mail_state') WHERE name='inbox_claim_id')`).Scan(&inboxClaimColumn); err != nil {
		return err
	}
	if !inboxClaimColumn {
		if _, err := tx.Exec("ALTER TABLE domain_mail_state ADD COLUMN inbox_claim_id TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	// Existing Inbox-only keys already represent an active claim.
	if _, err := tx.Exec("UPDATE domain_mail_state SET inbox_claim_id=substr(ownership_id,7) WHERE ownership_id LIKE 'inbox:%' AND inbox_claim_id=''"); err != nil {
		return err
	}
	var active bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM domain_mail_state WHERE inbox_claim_id<>'')").Scan(&active); err != nil {
		return err
	}
	if active {
		if err := recordSchemaVersion(tx, InboxSigningSchemaVersion, "Protect shared Inbox signing keys", ""); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// InboxDomainClaim returns only the active claim of this exact owner.
func (s *Store) InboxDomainClaim(ctx context.Context, did, domain string) (string, error) {
	var claim, ownership string
	err := s.db.QueryRowContext(ctx, `SELECT inbox_claim_id,ownership_id FROM domain_mail_state WHERE domain=? AND member_did=? AND inbox_claim_id<>''`, domain, did).Scan(&claim, &ownership)
	if err != nil {
		return "", err
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return "", err
	}
	defer closeAccounts()
	matches, err := inboxClaimEnrollmentMatches(ctx, accounts, did, domain, ownership)
	if err != nil {
		return "", err
	}
	if !matches {
		return "", sql.ErrNoRows
	}
	return claim, nil
}
