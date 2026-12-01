// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (s *Store) SetDomainInboxUse(ctx context.Context, did, domain string, enabled bool) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin Inbox domain usage: %w", err)
	}
	defer tx.Rollback()
	var owned string
	err = tx.QueryRowContext(ctx, `SELECT domain FROM member_domains WHERE domain = ? AND did = ?`, domain, did).Scan(&owned)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDomainNotFound
	}
	if err != nil {
		return fmt.Errorf("check Inbox domain owner: %w", err)
	}
	if enabled {
		_, err = tx.ExecContext(ctx, `INSERT INTO inbox_domain_usage (domain) VALUES (?) ON CONFLICT(domain) DO NOTHING`, owned)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM inbox_domain_usage WHERE domain = ?`, owned)
	}
	if err != nil {
		return fmt.Errorf("set Inbox domain usage: %w", err)
	}
	return tx.Commit()
}
