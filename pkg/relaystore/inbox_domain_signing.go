// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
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
	var owner, oldClaim string
	err = tx.QueryRowContext(ctx, `SELECT member_did, ownership_id FROM domain_mail_state WHERE domain=?`, domain).Scan(&owner, &oldClaim)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return keys, err
	}
	if err == nil {
		if owner != did || oldClaim != "inbox:"+claim {
			return keys, ErrAccountHandoffConflict
		}
		return s.inboxDomainSigningKeys(ctx, tx, did, domain, claim)
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return keys, err
	}
	defer closeAccounts()
	var taken bool
	if err := accounts.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM member_domains WHERE domain=?)`, domain).Scan(&taken); err != nil {
		return keys, err
	}
	if taken {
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
	if _, err = tx.ExecContext(ctx, `INSERT INTO domain_mail_state (domain, member_did, ownership_id, selector, dkim_rsa_privkey, dkim_ed_privkey) VALUES (?,?,?,?,?,?)`, domain, did, "inbox:"+claim, keys.Selector, rsa, ed); err != nil {
		return keys, err
	}
	return keys, tx.Commit()
}

func (s *Store) GetInboxDomainSigningKeys(ctx context.Context, did, domain, claim string) (DomainSigningKeys, error) {
	return s.inboxDomainSigningKeys(ctx, s.db, did, domain, claim)
}

func (s *Store) inboxDomainSigningKeys(ctx context.Context, db rowQuerier, did, domain, claim string) (DomainSigningKeys, error) {
	var keys DomainSigningKeys
	err := db.QueryRowContext(ctx, `SELECT selector,dkim_rsa_privkey,dkim_ed_privkey FROM domain_mail_state WHERE domain=? AND member_did=? AND ownership_id=?`, domain, did, "inbox:"+claim).Scan(&keys.Selector, &keys.RSA, &keys.Ed)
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
