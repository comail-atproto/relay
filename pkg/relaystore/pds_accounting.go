// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrPDSAccountingUnavailable = errors.New("PDS submission accounting unavailable")

type PDSAccountingEntry struct {
	Recipient string
	State     string
	MessageID int64
}

func (s *Store) migratePDSAccounting() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS pds_submission_accounting (member_did TEXT NOT NULL, operation_key TEXT NOT NULL, recipient_key TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('uncharged','charged')), message_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(member_did,operation_key,recipient_key)); CREATE INDEX IF NOT EXISTS idx_pds_submission_message ON pds_submission_accounting(message_id)`)
	return err
}
func (s *Store) pdsAccountingKeys(actor, operation, recipient string) (string, string, error) {
	if len(s.piiKey) != 32 || actor == "" || operation == "" || recipient == "" {
		return "", "", ErrPDSAccountingUnavailable
	}
	digest := func(label string, values ...string) string {
		mac := hmac.New(sha256.New, s.piiKey)
		mac.Write([]byte(label))
		raw, _ := json.Marshal(values)
		mac.Write(raw)
		return hex.EncodeToString(mac.Sum(nil))
	}
	return digest("pds-accounting-operation-v1\x00", actor, operation), digest("pds-accounting-recipient-v1\x00", actor, operation, recipient), nil
}
func (s *Store) PreparePDSAccounting(ctx context.Context, actor, operation string, attempt uint32, recipients []string) ([]PDSAccountingEntry, error) {
	if attempt == 0 || attempt > 5 || len(recipients) == 0 || len(recipients) > 100 {
		return nil, ErrPDSAccountingUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result := make([]PDSAccountingEntry, 0, len(recipients))
	seen := map[string]bool{}
	for _, recipient := range recipients {
		if seen[recipient] {
			return nil, ErrPDSAccountingUnavailable
		}
		seen[recipient] = true
		op, key, err := s.pdsAccountingKeys(actor, operation, recipient)
		if err != nil {
			return nil, err
		}
		if attempt == 1 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO pds_submission_accounting(member_did,operation_key,recipient_key,state) VALUES(?,?,?,'uncharged') ON CONFLICT DO NOTHING`, actor, op, key); err != nil {
				return nil, err
			}
		}
		var item PDSAccountingEntry
		item.Recipient = recipient
		err = tx.QueryRowContext(ctx, `SELECT state,message_id FROM pds_submission_accounting WHERE member_did=? AND operation_key=? AND recipient_key=?`, actor, op, key).Scan(&item.State, &item.MessageID)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && item.State != "uncharged" && item.State != "charged") {
			return nil, ErrPDSAccountingUnavailable
		}
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// CheckAndIncrementPDSSendRates commits the quota debit and its replay proof
// together. A failed transaction leaves no partial charge to recover.
func (s *Store) CheckAndIncrementPDSSendRates(ctx context.Context, actor, domain, operation string, recipients []string, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) (int, error) {
	return s.recordPDSDeliveryRates(ctx, actor, actor, domain, operation, recipients, domainHourly, domainDaily, accountHourly, accountDaily, at)
}

// RecordInboxPDSSendRates charges only the mailbox safety counters. The replay proof stays with the sender.
func (s *Store) RecordInboxPDSSendRates(ctx context.Context, actor, operation string, recipients []string, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) (int, error) {
	return s.recordPDSDeliveryRates(ctx, actor, InboxRateCounterKey(actor), "comail.at", operation, recipients, domainHourly, domainDaily, accountHourly, accountDaily, at)
}

// InboxRateCounterKey uses a separate namespace from the DIDs used for plan quotas.
func InboxRateCounterKey(actor string) string { return "inbox:" + actor }

func (s *Store) recordPDSDeliveryRates(ctx context.Context, actor, counterOwner, domain, operation string, recipients []string, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) (int, error) {
	if counterOwner == "" || domain == "" || len(recipients) == 0 || len(recipients) > 100 {
		return 0, ErrPDSAccountingUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var keys []string
	var operationKey string
	seen := make(map[string]bool, len(recipients))
	for _, recipient := range recipients {
		if seen[recipient] {
			return 0, ErrPDSAccountingUnavailable
		}
		seen[recipient] = true
		op, key, err := s.pdsAccountingKeys(actor, operation, recipient)
		if err != nil {
			return 0, err
		}
		operationKey = op
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM pds_submission_accounting WHERE member_did=? AND operation_key=? AND recipient_key=?`, actor, op, key).Scan(&state); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, ErrPDSAccountingUnavailable
			}
			return 0, err
		}
		switch state {
		case "uncharged":
			keys = append(keys, key)
		case "charged":
		default:
			return 0, ErrPDSAccountingUnavailable
		}
	}
	if len(keys) > 0 {
		if err := checkAndIncrementSendRates(ctx, tx, counterOwner, domain, len(keys), domainHourly, domainDaily, accountHourly, accountDaily, at); err != nil {
			return 0, err
		}
		for _, key := range keys {
			result, err := tx.ExecContext(ctx, `UPDATE pds_submission_accounting SET state='charged' WHERE member_did=? AND operation_key=? AND recipient_key=? AND state='uncharged'`, actor, operationKey, key)
			if err != nil {
				return 0, err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return 0, err
			}
			if changed != 1 {
				return 0, ErrPDSAccountingUnavailable
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(keys), nil
}

func (s *Store) BindPDSMessage(ctx context.Context, actor, operation, recipient string, id int64) error {
	if id <= 0 {
		return ErrPDSAccountingUnavailable
	}
	op, key, err := s.pdsAccountingKeys(actor, operation, recipient)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE pds_submission_accounting SET message_id=? WHERE member_did=? AND operation_key=? AND recipient_key=? AND state='charged' AND message_id=0`, id, actor, op, key)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return fmt.Errorf("%w: message binding", ErrPDSAccountingUnavailable)
	}
	return nil
}
