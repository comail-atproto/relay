// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
)

func (s *Store) InsertMemberDomain(ctx context.Context, d *MemberDomain) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("insert member domain begin: %w", err)
	}
	defer tx.Rollback()
	if err := s.insertMemberDomainTx(ctx, tx, d); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertMemberDomainTx(ctx context.Context, tx *sql.Tx, d *MemberDomain) error {
	encEmail, err := s.encryptPrivateText(d.ContactEmail, "member_domains", "contact_email", d.Domain)
	if err != nil {
		return fmt.Errorf("encrypt contact_email: %w", err)
	}
	encRSA, err := s.encryptPrivateDKIM(d.DKIMRSAPriv, d.Domain, "dkim_rsa_privkey")
	if err != nil {
		return fmt.Errorf("encrypt dkim_rsa: %w", err)
	}
	encEd, err := s.encryptPrivateDKIM(d.DKIMEdPriv, d.Domain, "dkim_ed_privkey")
	if err != nil {
		return fmt.Errorf("encrypt dkim_ed: %w", err)
	}
	encForwardTo, err := s.encryptPrivateText(d.ForwardTo, "member_domains", "forward_to", d.Domain)
	if err != nil {
		return fmt.Errorf("encrypt forward_to: %w", err)
	}
	// The legacy NOT NULL key columns require empty blobs until Accounts drops them.
	_, err = tx.ExecContext(ctx,
		`INSERT INTO member_domains (domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, forward_to, contact_email, created_at, ownership_id)
		 VALUES (?, ?, ?, x'', x'', ?, ?, ?, ?, ?)`,
		d.Domain, d.DID, d.APIKeyHash, d.DKIMSelector, encForwardTo, encEmail,
		formatTime(d.CreatedAt), "legacy:"+d.Domain,
	)
	if err != nil {
		return fmt.Errorf("insert member domain: %w", err)
	}
	if _, err := s.fixtureMailExec(ctx, tx, `
		INSERT INTO domain_mail_state (domain, member_did, dkim_rsa_privkey, dkim_ed_privkey, ownership_id, selector)
		VALUES (?, ?, ?, ?, ?, ?)`, d.Domain, d.DID, encRSA, encEd, "legacy:"+d.Domain, d.DKIMSelector); err != nil {
		return fmt.Errorf("insert domain mail state: %w", err)
	}
	if err := insertDefaultDomainInboundStateTx(ctx, tx, d.Domain, d.ForwardTo, d.CreatedAt); err != nil {
		return fmt.Errorf("insert member domain inbound state: %w", err)
	}
	return nil
}

func (s *Store) DeleteMemberDomain(ctx context.Context, did, domain string) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("delete member domain begin tx: %w", err)
	}
	defer tx.Rollback()

	// Keep ownership checking in the deletion transaction. Missing and
	// unowned domains must return the same sentinel.
	var owner string
	var inboxUse bool
	err = tx.QueryRowContext(ctx,
		`SELECT did, EXISTS (SELECT 1 FROM inbox_domain_usage WHERE domain = d.domain)
		 FROM member_domains AS d WHERE domain = ?`, domain,
	).Scan(&owner, &inboxUse)
	if err == sql.ErrNoRows {
		return ErrDomainNotFound
	}
	if err != nil {
		return fmt.Errorf("delete member domain owner check: %w", err)
	}
	if owner != did {
		return ErrDomainNotFound
	}
	if inboxUse {
		return ErrDomainInboxActive
	}
	var active int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM address_allocations WHERE domain=? AND state='active'", domain).Scan(&active); err != nil {
		return fmt.Errorf("delete member domain alias check: %w", err)
	}
	if active > 0 {
		return ErrDomainAliasesActive
	}

	if err := deleteDomainMailRows(ctx, tx, did, domain); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending_enrollments WHERE domain = ?`, domain); err != nil {
		return fmt.Errorf("delete pending_enrollments: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM member_domains WHERE domain = ? AND did = ?`, domain, did); err != nil {
		return fmt.Errorf("delete member_domains: %w", err)
	}

	return tx.Commit()
}

func (s *Store) SetForwardTo(ctx context.Context, domain, forwardTo string) error {
	enc, err := s.encryptPrivateText(forwardTo, "member_domains", "forward_to", domain)
	if err != nil {
		return fmt.Errorf("encrypt forward_to: %w", err)
	}
	res, err := s.execAccountWrite(ctx,
		`UPDATE member_domains SET forward_to = ? WHERE domain = ?`,
		enc, domain,
	)
	if err != nil {
		return fmt.Errorf("set forward_to: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set forward_to rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	return nil
}
