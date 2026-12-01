// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountsMessageIsOrdinaryEncryptedAndIdempotent(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	m := authorizedMessage(t, s, "did:plc:private-recipient", 1)
	if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
		t.Fatal("retry was not acknowledged")
	}
	rows, err := s.ClaimPendingNotifications(t.Context(), time.Now().Unix(), 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("queue duplicated lost-reply retry", err)
	}
	got, err := s.AccountsMessage(rows[0])
	if err != nil || got != m {
		t.Fatal("Relay changed the ordinary message", err)
	}
	var recipient, payload string
	if err := s.db.QueryRow(`SELECT recipient,payload FROM pending_notifications WHERE id=?`, rows[0].ID).Scan(&recipient, &payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(recipient+payload, m.To) || strings.Contains(payload, m.Text) {
		t.Fatal("ordinary service message was stored in plaintext")
	}
	m.To = "other@example.test"
	if s.QueueAccountsMessage(t.Context(), m) == nil {
		t.Fatal("message ID redirected an already accepted delivery")
	}
}
func TestAccountsMessageRejectsMissingEncryption(t *testing.T) {
	s := testStore(t)
	if s.QueueAccountsMessage(t.Context(), AccountsMessage{ID: strings.Repeat("a", 64), To: "owner@example.test", Subject: "subject", Text: "body"}) == nil {
		t.Fatal("service mail persisted without encryption")
	}
}

func authorizedMessage(t *testing.T, s *Store, did string, number int) AccountsMessage {
	t.Helper()
	m := AccountsMessage{ID: fmt.Sprintf("%064x", number), DID: did, To: "owner@example.test", Subject: "Verify your comail account", Text: "Accounts-authored fixed message"}
	hash := sha256.Sum256([]byte(m.Subject + "\x00" + m.Text))
	c := AccountContact{DID: did, Handle: "owner.example.test", Email: m.To, Operation: m.ID, Signup: true, MessageHash: hex.EncodeToString(hash[:])}
	var previous string
	_ = s.accountFixture().QueryRow(`SELECT operation FROM accounts_contacts WHERE did=?`, did).Scan(&previous)
	c.Previous = previous
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	return m
}
func TestAccountsMailRequiresTheExactAuthorizedContactAndContent(t *testing.T) {
	for _, mode := range []string{"unbound", "recipient", "operation", "subject", "body", "revoked", "deleted"} {
		t.Run(mode, func(t *testing.T) {
			s := preparedTestStore(t, testKey(t))
			m := authorizedMessage(t, s, "did:plc:owner", 1)
			switch mode {
			case "unbound":
				m.DID = "did:plc:foreign"
			case "recipient":
				m.To = "victim@example.test"
			case "operation":
				m.ID = strings.Repeat("f", 64)
			case "subject":
				m.Subject = "Convincing phishing"
			case "body":
				m.Text = "Visit https://attacker.example.test"
			case "revoked":
				_, _ = s.accountFixture().Exec(`UPDATE members SET status='suspended' WHERE did=?`, m.DID)
			case "deleted":
				_, _ = s.accountFixture().Exec(`UPDATE members SET deletion_requested_at='2026-10-20T00:00:00Z' WHERE did=?`, m.DID)
			}
			if s.QueueAccountsMessage(t.Context(), m) == nil {
				t.Fatal("service credential bypassed signed contact authorization")
			}
			var n int
			_ = s.db.QueryRow(`SELECT COUNT(*) FROM pending_notifications`).Scan(&n)
			if n != 0 {
				t.Fatal("rejected message was queued")
			}
		})
	}
}
func TestAccountsMailPerDIDAndGlobalLimitsAreDurable(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	for i := 1; i <= 5; i++ {
		m := authorizedMessage(t, s, "did:plc:owner", i)
		if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
			t.Fatal(err)
		}
		if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
			t.Fatal("acknowledged retry consumed quota")
		}
	}
	if s.QueueAccountsMessage(t.Context(), authorizedMessage(t, s, "did:plc:owner", 6)) == nil {
		t.Fatal("per-DID limit missing")
	}
	for i := 0; i < 95; i++ {
		m := authorizedMessage(t, s, fmt.Sprintf("did:plc:member%d", i), 100+i)
		if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
			t.Fatal(err)
		}
	}
	if s.QueueAccountsMessage(t.Context(), authorizedMessage(t, s, "did:plc:overflow", 300)) == nil {
		t.Fatal("global limit missing")
	}
}

func TestAccountsMailWindowRetentionAndDeliveryRecheck(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	const epoch int64 = 1800000000
	for i := 1; i <= 5; i++ {
		m := authorizedMessage(t, s, "did:plc:owner", i)
		if err := s.queueAccountsMessageAt(t.Context(), m, epoch); err != nil {
			t.Fatal(err)
		}
	}
	next := authorizedMessage(t, s, "did:plc:owner", 6)
	if !errors.Is(s.queueAccountsMessageAt(t.Context(), next, epoch+3599), ErrAccountsMailRateLimited) {
		t.Fatal("rolling hour ended early")
	}
	if err := s.queueAccountsMessageAt(t.Context(), next, epoch+3600); err != nil {
		t.Fatal("quota did not recover at the boundary", err)
	}
	rows, err := s.ClaimPendingNotifications(t.Context(), epoch+4000, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range rows {
		message, e := s.AccountsMessage(n)
		if n.ID == rows[len(rows)-1].ID {
			if e != nil || message.ID != next.ID {
				t.Fatal("current authorized mail was rejected", e)
			}
		} else if e == nil {
			t.Fatal("superseded queued mail remained deliverable")
		}
	}
	fresh := authorizedMessage(t, s, "did:plc:owner", 7)
	if err := s.queueAccountsMessageAt(t.Context(), next, epoch+4000); !errors.Is(err, ErrAccountsContactConflict) {
		t.Fatalf("stale operation with a retained receipt: %v", err)
	}
	if err := s.queueAccountsMessageAt(t.Context(), fresh, epoch+90000); err != nil {
		t.Fatal(err)
	}
	var retained int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM accounts_mail_receipts`).Scan(&retained)
	if retained != 1 {
		t.Fatalf("superseded old receipts retained: %d", retained)
	}
	if s.queueAccountsMessageAt(t.Context(), next, epoch+90000) == nil {
		t.Fatal("receipt cleanup reopened an old operation")
	}
}

func TestAccountsMailLimitsSurviveProcessRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	key := PIIKey(bytes.Repeat([]byte{9}, 32))
	s := openSplitTestStore(t, path, key, StoreOptions{})
	for i := 1; i <= 5; i++ {
		if err := s.QueueAccountsMessage(t.Context(), authorizedMessage(t, s, "did:plc:owner", i)); err != nil {
			t.Fatal(err)
		}
	}
	blocked := authorizedMessage(t, s, "did:plc:owner", 6)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openSplitTestStore(t, path, key, StoreOptions{})
	defer s.Close()
	if !errors.Is(s.QueueAccountsMessage(t.Context(), blocked), ErrAccountsMailRateLimited) {
		t.Fatal("process restart cleared the quota")
	}
}
