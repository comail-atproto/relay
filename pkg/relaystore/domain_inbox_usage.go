// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// DomainUsedByInbox reads product usage without loading the signing keys.
// Missing and foreign domains return the same error.
func (s *Store) DomainUsedByInbox(ctx context.Context, did, domain string) (bool, error) {
	var enabled bool
	err := s.accountsDB.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM inbox_domain_usage AS u WHERE u.domain = d.domain
	) FROM member_domains AS d WHERE d.domain = ? AND d.did = ?`, domain, did).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrDomainNotFound
	}
	if err != nil {
		return false, fmt.Errorf("read Inbox domain usage: %w", err)
	}
	if !enabled {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM domain_mail_state WHERE domain=? AND member_did=? AND inbox_claim_id<>'')`, domain, did).Scan(&enabled)
	}
	return enabled, err
}

func checkMemberInboxUse(ctx context.Context, tx rowQuerier, did string) error {
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM inbox_domain_usage u JOIN member_domains d ON d.domain=u.domain WHERE d.did=?)`, did).Scan(&active); err != nil {
		return fmt.Errorf("check member Inbox use: %w", err)
	}
	if active {
		return ErrDomainInboxActive
	}
	return nil
}
