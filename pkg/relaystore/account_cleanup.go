// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

type AccountCleanupDomain struct {
	Domain      string `json:"domain"`
	OwnershipID string `json:"ownership_id"`
}

type AccountCleanup struct {
	OperationID string                 `json:"operation_id"`
	Kind        string                 `json:"kind"`
	Domains     []AccountCleanupDomain `json:"domains"`
}

func (s *Store) CleanupAccountMail(ctx context.Context, did string, c AccountCleanup, anonDID string, anonRecipient func(string) string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	c.Domains = slices.Clone(c.Domains)
	slices.SortFunc(c.Domains, func(a, b AccountCleanupDomain) int { return cmp.Compare(a.Domain, b.Domain) })
	payload, err := json.Marshal(c)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(append([]byte(did+"\x00"), payload...)))
	var previous string
	err = tx.QueryRowContext(ctx, "SELECT request_digest FROM account_cleanup_receipts WHERE operation_id=?", c.OperationID).Scan(&previous)
	if err == nil {
		if previous != digest {
			return ErrAccountHandoffConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var inboxActive bool
	query := "SELECT EXISTS(SELECT 1 FROM domain_mail_state WHERE member_did=? AND inbox_claim_id<>''"
	args := []any{did}
	if c.Kind == "domain" {
		if len(c.Domains) != 1 {
			return ErrAccountHandoffConflict
		}
		query += " AND domain=?"
		args = append(args, c.Domains[0].Domain)
	}
	if err := tx.QueryRowContext(ctx, query+")", args...).Scan(&inboxActive); err != nil {
		return err
	}
	if inboxActive {
		return ErrDomainInboxActive
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return err
	}
	defer closeAccounts()
	domains, err := s.checkCleanupOwnership(ctx, accounts, did, c)
	if err != nil {
		return err
	}

	if c.Kind != "domain" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_webhook_deliveries WHERE endpoint_id IN
			(SELECT id FROM inbound_webhook_endpoints WHERE owner_did=?)`, did); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM inbound_webhook_endpoints WHERE owner_did=?", did); err != nil {
			return err
		}
	}
	switch c.Kind {
	case "domain":
		if err := deleteDomainMailRows(ctx, tx, did, domains[0]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM inbound_messages WHERE member_did='' AND domain=?", domains[0]); err != nil {
			return err
		}
	case "delete":
		if err := deleteMemberMailRows(ctx, tx, did, domains); err != nil {
			return err
		}
		if err := deleteUnattributedInbound(ctx, tx, did, domains); err != nil {
			return err
		}
	case "gdpr":
		if _, err := tx.ExecContext(ctx, "DELETE FROM member_support_tiers WHERE member_did=?", did); err != nil {
			return err
		}
		if _, err := s.anonymizeFeedbackEventsTx(ctx, tx, did, anonDID, anonRecipient); err != nil {
			return err
		}
		if _, err := s.anonymizeSuppressionsTx(ctx, tx, did, anonDID, anonRecipient); err != nil {
			return err
		}
		if _, err := anonymizeSendTestResultsTx(ctx, tx, domains, anonRecipient); err != nil {
			return err
		}
		if err := deleteMemberMailOwnership(ctx, tx, did, domains); err != nil {
			return err
		}
	default:
		return ErrAccountHandoffConflict
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO account_cleanup_receipts VALUES (?,?)", c.OperationID, digest); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) checkCleanupOwnership(ctx context.Context, accounts sqlReader, did string, c AccountCleanup) ([]string, error) {
	if c.Kind != "domain" {
		check := "SELECT EXISTS(SELECT 1 FROM members WHERE did=?"
		args := []any{did}
		check += " AND deletion_operation_id=? AND deletion_kind=? AND deletion_cleanup_started_at<>''"
		args = append(args, c.OperationID, c.Kind)
		var current bool
		if err := accounts.QueryRowContext(ctx, check+")", args...).Scan(&current); err != nil {
			return nil, err
		}
		if !current {
			return nil, ErrAccountHandoffConflict
		}
		if err := checkMemberInboxUse(ctx, accounts, did); err != nil {
			return nil, err
		}
	}
	query := "SELECT domain,ownership_id FROM member_domains WHERE did=?"
	args := []any{did}
	if c.Kind == "domain" {
		if len(c.Domains) != 1 {
			return nil, ErrAccountHandoffConflict
		}
		query += " AND domain=? AND NOT EXISTS (SELECT 1 FROM inbox_domain_usage WHERE domain=member_domains.domain)" +
			" AND NOT EXISTS (SELECT 1 FROM address_allocations WHERE domain=member_domains.domain AND state='active')"
		args = append(args, c.Domains[0].Domain)
		query += " AND deletion_operation_id=? AND deletion_cleanup_started_at<>''"
		args = append(args, c.OperationID)
	}
	rows, err := accounts.QueryContext(ctx, query+" ORDER BY domain", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requested := c.Domains
	var domains []string
	for rows.Next() {
		var d AccountCleanupDomain
		if err := rows.Scan(&d.Domain, &d.OwnershipID); err != nil {
			return nil, err
		}
		if len(domains) >= len(requested) || requested[len(domains)] != d {
			return nil, ErrAccountHandoffConflict
		}
		domains = append(domains, d.Domain)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(domains) != len(requested) {
		return nil, ErrAccountHandoffConflict
	}
	return domains, nil
}
