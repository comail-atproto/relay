// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const hostedKeyPrefix = "hmac:v1:"

func isHostedKey(value string) bool {
	digest, ok := strings.CutPrefix(value, hostedKeyPrefix)
	if !ok || len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// Builders-only senders retain readable history. Every registered Inbox sender
// uses private delivery keys, including Builders members, because lookups need
// one key form per sender and Inbox mail is personal.
func (s *Store) hostedSender(ctx context.Context, q rowQuerier, did string) (bool, error) {
	if !s.InboxDeliverySendersEnabled() {
		return false, nil
	}
	var registered bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_senders WHERE did=? AND inbox_first_seen<>'')`, did).Scan(&registered); err != nil || !registered {
		return false, err
	}
	if len(s.piiKey) != 32 {
		return false, ErrPDSAccountingUnavailable
	}
	return true, nil
}

func (s *Store) hostedKey(label string, values ...string) string {
	mac := hmac.New(sha256.New, s.piiKey)
	mac.Write([]byte("hosted-delivery-" + label + "-v1\x00"))
	raw, _ := json.Marshal(values)
	mac.Write(raw)
	return hostedKeyPrefix + hex.EncodeToString(mac.Sum(nil))
}

func (s *Store) messageKey(value string) string {
	if value == "" || isHostedKey(value) || len(s.piiKey) != 32 {
		return value
	}
	return s.hostedKey("message", strings.TrimSpace(value))
}

func (s *Store) recipientKey(did, value string) string {
	if value == "" || isHostedKey(value) || len(s.piiKey) != 32 {
		return value
	}
	return s.hostedKey("recipient", did, strings.ToLower(strings.TrimSpace(value)))
}

func (s *Store) fromKey(did, value string) string {
	local, domain, _ := strings.Cut(value, "@")
	if value == "" || isHostedKey(local) || len(s.piiKey) != 32 {
		return value
	}
	// The sender domain is routing data. Keep it for existing domain rates,
	// while the keyed local part preserves the exact From binding on retries.
	return s.hostedKey("from", did, value) + "@" + domain
}

func (s *Store) privateRecipient(ctx context.Context, did, recipient string) (string, error) {
	hosted, err := s.hostedSender(ctx, s.db, did)
	if err != nil {
		return "", err
	}
	if hosted {
		return s.recipientKey(did, recipient), nil
	}
	return recipient, nil
}

// MessageEnvelopeMatches checks both storage formats without recovering an
// Inbox address. The row still belongs to the authenticated sender.
func (s *Store) MessageEnvelopeMatches(m *Message, did, from, to string) bool {
	return m != nil && m.MemberDID == did &&
		(m.FromAddr == from || m.FromAddr == s.fromKey(did, from)) &&
		(m.ToAddr == to || m.ToAddr == s.recipientKey(did, to))
}

func (s *Store) privateMessage(m *Message) (Message, string, string) {
	copy := *m
	_, domain, _ := strings.Cut(strings.ToLower(m.ToAddr), "@")
	// VERP reports supply a short SHA-256 recipient hash. Store its HMAC so
	// authenticated feedback can select a fan-out recipient without an address.
	h := sha256.Sum256([]byte(m.ToAddr))
	verp := s.hostedKey("verp", m.MemberDID, hex.EncodeToString(h[:8]))
	copy.FromAddr = s.fromKey(m.MemberDID, m.FromAddr)
	copy.ToAddr = s.recipientKey(m.MemberDID, m.ToAddr)
	copy.MessageID = s.messageKey(m.MessageID)
	// Historical automated mail must keep its exclusion after hashing its ID.
	copy.IsTest = copy.IsTest || strings.Contains(m.MessageID, ".warmup@") || strings.Contains(m.MessageID, ".test-send@")
	return copy, s.hostedKey("domain", m.MemberDID, domain), verp
}

func (s *Store) migrateHostedMessageColumns() error {
	for _, column := range []string{"recipient_domain_key", "recipient_verp_key"} {
		var exists bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('messages') WHERE name=?)`, column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := s.db.Exec(`ALTER TABLE messages ADD COLUMN ` + column + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
	return nil
}
