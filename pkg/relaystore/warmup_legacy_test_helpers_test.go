// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

// insertLegacyOperatorWarmupSend bypasses the hardened writer for fixtures
// that model rows created by a pre-boundary binary. Keeping that bypass
// explicit prevents migration tests from weakening the production write
// contract merely to manufacture historical bad data.
func insertLegacyOperatorWarmupSend(t *testing.T, s *Store, send *OperatorWarmupSend) {
	t.Helper()
	kind := send.Kind
	if kind == "" {
		kind = OpWarmupSharedPlatform
	}
	_, err := s.db.ExecContext(context.Background(),
		`INSERT INTO operator_warmup_sends (message_id, recipient, recipient_domain, sender_domain, from_addr, status, smtp_code, error, created_at, delivered_at, subject, kind, sender_did)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		send.MessageID, send.Recipient, send.RecipientDomain, send.SenderDomain, send.FromAddr,
		send.Status, send.SMTPCode, send.Error, formatTime(send.CreatedAt), formatTime(send.DeliveredAt),
		send.Subject, kind, send.SenderDID,
	)
	if err != nil {
		t.Fatalf("insert legacy fixture send %s: %v", send.MessageID, err)
	}
}
