// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

func hostedPrivacySenders(ctx context.Context, s *Store, tx *sql.Tx) ([]string, error) {
	if !s.InboxDeliverySendersEnabled() {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT did FROM delivery_senders WHERE inbox_first_seen<>''`)
	if err != nil {
		return nil, err
	}
	var candidates []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, did)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	var senders []string
	for _, did := range candidates {
		hosted, err := s.hostedSender(ctx, tx, did)
		if err != nil {
			return nil, err
		}
		if hosted {
			senders = append(senders, did)
		}
	}
	return senders, nil
}

var HostedDeliveryPrivacy = DataMigration{
	Name:              "2026-11-22-hosted-delivery-privacy",
	Description:       "Replace hosted Inbox delivery addresses with keyed lookups",
	RequiredAtStartup: true,
	CountCap:          100_000,
	CountAffected: func(ctx context.Context, s *Store, tx *sql.Tx) (int, error) {
		senders, err := hostedPrivacySenders(ctx, s, tx)
		if err != nil {
			return 0, err
		}
		var total int
		for _, did := range senders {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM messages WHERE member_did=?) +
				(SELECT COUNT(*) FROM feedback_events WHERE member_did=?) +
				(SELECT COUNT(*) FROM suppressions WHERE member_did=?)`, did, did, did).Scan(&n); err != nil {
				return 0, err
			}
			total += n
		}
		return total, nil
	},
	Apply: func(ctx context.Context, s *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		// Erase replaced cell contents so new SQLite backups cannot retain
		// readable addresses in free space. Startup truncates the old WAL.
		if _, err := tx.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
			return 0, err
		}
		senders, err := hostedPrivacySenders(ctx, s, tx)
		if err != nil {
			return 0, err
		}
		var total int
		for _, did := range senders {
			audit.Row(did, "protect", "delivery messages, feedback and suppressions")
			rows, err := tx.QueryContext(ctx, `SELECT id, member_did, from_addr, to_addr, message_id, status, smtp_code, created_at, delivered_at, content_fingerprint, is_test, category FROM messages WHERE member_did=?`, did)
			if err != nil {
				return 0, err
			}
			var messages []*Message
			for rows.Next() {
				m, err := scanMessage(rows)
				if err != nil {
					_ = rows.Close()
					return 0, err
				}
				messages = append(messages, m)
			}
			err = rows.Err()
			_ = rows.Close()
			if err != nil {
				return 0, err
			}
			for _, m := range messages {
				if isHostedKey(m.ToAddr) {
					continue
				}
				private, domain, verp := s.privateMessage(m)
				if _, err := tx.ExecContext(ctx, `UPDATE messages SET from_addr=?, to_addr=?, message_id=?, is_test=?, recipient_domain_key=?, recipient_verp_key=? WHERE id=?`,
					private.FromAddr, private.ToAddr, private.MessageID, private.IsTest, domain, verp, m.ID); err != nil {
					return 0, err
				}
				total++
			}
			rows, err = tx.QueryContext(ctx, `SELECT id, message_id, recipient, details FROM feedback_events WHERE member_did=?`, did)
			if err != nil {
				return 0, err
			}
			var events []FeedbackEvent
			for rows.Next() {
				var e FeedbackEvent
				if err := rows.Scan(&e.ID, &e.MessageID, &e.Recipient, &e.Details); err != nil {
					_ = rows.Close()
					return 0, err
				}
				events = append(events, e)
			}
			err = rows.Err()
			_ = rows.Close()
			if err != nil {
				return 0, err
			}
			for _, e := range events {
				if _, err := tx.ExecContext(ctx, `UPDATE feedback_events SET message_id=?, recipient=?, details=? WHERE id=?`,
					s.messageKey(e.MessageID), s.recipientKey(did, e.Recipient), loghash.ScrubAddresses(e.Details), e.ID); err != nil {
					return 0, err
				}
				total++
			}
			rows, err = tx.QueryContext(ctx, `SELECT recipient_addr FROM suppressions WHERE member_did=?`, did)
			if err != nil {
				return 0, err
			}
			var recipients []string
			for rows.Next() {
				var recipient string
				if err := rows.Scan(&recipient); err != nil {
					_ = rows.Close()
					return 0, err
				}
				recipients = append(recipients, recipient)
			}
			err = rows.Err()
			_ = rows.Close()
			if err != nil {
				return 0, err
			}
			for _, recipient := range recipients {
				if _, err := tx.ExecContext(ctx, `UPDATE suppressions SET recipient_addr=? WHERE member_did=? AND recipient_addr=?`, s.recipientKey(did, recipient), did, recipient); err != nil {
					return 0, err
				}
				total++
			}
		}
		return total, nil
	},
}

// HostedMemberDeliveryPrivacy reruns the same protection for Inbox senders who
// are also Builders members. The first migration skipped them. Rows that
// already use keys stay unchanged.
var HostedMemberDeliveryPrivacy = DataMigration{
	Name:              "2026-11-23-hosted-member-delivery-privacy",
	Description:       "Replace delivery addresses of Inbox senders who are also Builders members with keyed lookups",
	RequiredAtStartup: true,
	CountCap:          HostedDeliveryPrivacy.CountCap,
	CountAffected:     HostedDeliveryPrivacy.CountAffected,
	Apply:             HostedDeliveryPrivacy.Apply,
}

func (s *Store) truncateHostedPrivacyWAL() error {
	var busy, log, checkpointed int
	if err := s.db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &checkpointed); err != nil {
		return err
	}
	if busy != 0 {
		return fmt.Errorf("hosted privacy WAL checkpoint is busy")
	}
	return nil
}
