// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"database/sql"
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
		if oldClaim != "inbox:"+claim && (accountErr != nil || oldClaim != ownershipID) {
			return keys, ErrAccountHandoffConflict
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
	return s.inboxDomainSigningKeys(ctx, s.db, did, domain, claim)
}

func (s *Store) inboxDomainSigningKeys(ctx context.Context, db rowQuerier, did, domain, claim string) (DomainSigningKeys, error) {
	var keys DomainSigningKeys
	err := db.QueryRowContext(ctx, `SELECT selector,dkim_rsa_privkey,dkim_ed_privkey FROM domain_mail_state WHERE domain=? AND member_did=? AND inbox_claim_id=? AND inbox_claim_id<>''`, domain, did, claim).Scan(&keys.Selector, &keys.RSA, &keys.Ed)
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
	if strings.HasPrefix(ownership, "inbox:") {
		_, err = tx.ExecContext(ctx, `DELETE FROM domain_mail_state WHERE domain=?`, domain)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE domain_mail_state SET inbox_claim_id='' WHERE domain=?`, domain)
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
	var conflicting bool
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM member_domains WHERE domain=? AND (did<>? OR ownership_id<>? OR deletion_operation_id<>''))`, domain, did, ownership).Scan(&conflicting); err != nil {
		return "", err
	}
	if conflicting {
		return "", sql.ErrNoRows
	}

	return claim, nil
}
