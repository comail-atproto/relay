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
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const NotificationKindAccountsMessage = "accounts_message"

const accountsMailPerDIDHour = 5
const accountsMailGlobalHour = 100

var ErrAccountsMailRateLimited = errors.New("account service mail rate limit exceeded")

type AccountsMessage struct {
	DID     string `json:"did"`
	ID      string `json:"id"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

func validAccountsMessage(m AccountsMessage) bool {
	a, err := mail.ParseAddress(m.To)
	return strings.HasPrefix(m.DID, "did:") && len(m.DID) <= 512 && err == nil && a.Address == m.To && !strings.ContainsAny(m.To, "\r\n") && validContactOperation(m.ID) && len(m.Subject) > 0 && len(m.Subject) <= 256 && !strings.ContainsAny(m.Subject, "\r\n\x00") && utf8.ValidString(m.Subject) && len(m.Text) > 0 && len(m.Text) <= 32768 && !strings.ContainsRune(m.Text, 0) && utf8.ValidString(m.Text)
}

// QueueAccountsMessage sends only the exact content authorized by the original
// browser-bound contact operation. Templates and verification stay in Accounts.
func (s *Store) QueueAccountsMessage(ctx context.Context, m AccountsMessage) error {
	return s.queueAccountsMessageAt(ctx, m, time.Now().UTC().Unix())
}
func (s *Store) queueAccountsMessageAt(ctx context.Context, m AccountsMessage, now int64) error {
	if !validAccountsMessage(m) || len(s.piiKey) != 32 {
		return errors.New("service message unavailable")
	}
	clear, err := json.Marshal(m)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, s.piiKey)
	_, _ = mac.Write([]byte("accounts-message-v1\x00"))
	_, _ = mac.Write(clear)
	digest := hex.EncodeToString(mac.Sum(nil))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	applied, err := s.checkAccountsMail(ctx, s.accountsDB, m)
	if err != nil {
		return err
	}
	var old string
	err = tx.QueryRowContext(ctx, `SELECT digest FROM accounts_mail_receipts WHERE id=?`, m.ID).Scan(&old)
	if err == nil {
		if old != digest {
			return ErrAccountsContactConflict
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	if applied {
		return ErrAccountsContactConflict
	}
	var global, account int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(did=?),0) FROM accounts_mail_receipts WHERE created_at>?`, m.DID, now-3600).Scan(&global, &account); err != nil {
		return err
	}
	if account >= accountsMailPerDIDHour || global >= accountsMailGlobalHour {
		return ErrAccountsMailRateLimited
	}
	if err := s.enqueuePrivateNotification(ctx, tx, NotificationKindAccountsMessage, clear, now); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO accounts_mail_receipts(id,digest,did,created_at) VALUES (?,?,?,?)`, m.ID, digest, m.DID, now)
	if err != nil {
		return err
	}
	// Keep current-operation receipts for lost-reply recovery; superseded receipts
	// expire after a day. The current operation fence rejects old replays after GC.
	var operations string
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT json_group_array(operation) FROM accounts_contacts`).Scan(&operations); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM accounts_mail_receipts WHERE created_at<=? AND id NOT IN (SELECT value FROM json_each(?))`, now-86400, operations); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) enqueuePrivateNotification(ctx context.Context, tx *sql.Tx, kind string, clear []byte, now int64) error {
	if len(s.piiKey) != 32 {
		return errors.New("notification encryption key unavailable")
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO pending_notifications(kind,recipient,payload,created_at,next_attempt_at) VALUES (?,'accounts','{}',?,?)`, kind, now, now)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	sealed, err := s.encryptPrivateText(string(clear), "pending_notifications", "payload", strconv.FormatInt(id, 10))
	if err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"sealed": sealed})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE pending_notifications SET payload=? WHERE id=?`, string(payload), id)
	return err
}

func (s *Store) AccountsMessage(n Notification) (AccountsMessage, error) {
	var m AccountsMessage
	sealed, ok := n.Payload["sealed"].(string)
	if !ok || n.Kind != NotificationKindAccountsMessage || len(n.Payload) != 1 || !strings.HasPrefix(sealed, piiPrefix) {
		return m, errors.New("invalid service message")
	}
	if strings.HasPrefix(sealed, boundPIIPrefix) && n.ID <= 0 {
		return m, errors.New("invalid service message")
	}
	clear, err := s.decryptPrivateText(sealed, "pending_notifications", "payload", strconv.FormatInt(n.ID, 10))
	if err != nil {
		return m, err
	}
	if json.Unmarshal([]byte(clear), &m) != nil || !validAccountsMessage(m) {
		return AccountsMessage{}, errors.New("invalid service message")
	}
	applied, err := s.checkAccountsMail(context.Background(), s.accountsDB, m)
	if err != nil {
		return AccountsMessage{}, err
	}
	if applied {
		return AccountsMessage{}, ErrAccountsContactConflict
	}
	return m, nil
}

// Subject cannot contain NUL, making this fingerprint unambiguous. Relay checks
// an Accounts-rendered message without learning verification-token semantics.
func accountsMessageHash(m AccountsMessage) string {
	sum := sha256.Sum256([]byte(m.Subject + "\x00" + m.Text))
	return hex.EncodeToString(sum[:])
}

func (s *Store) checkAccountsMail(ctx context.Context, q rowQuerier, m AccountsMessage) (bool, error) {
	var operation, hash, pending, contact, status, completed string
	var deleting bool
	var applied int
	err := q.QueryRowContext(ctx, `SELECT a.operation,a.message_hash,a.applied,m.pending_email,m.contact_email,m.status,`+memberDeletionCondition+`,m.deletion_completed_at FROM accounts_contacts a JOIN members m ON m.did=a.did WHERE a.did=?`, m.DID).Scan(&operation, &hash, &applied, &pending, &contact, &status, &deleting, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrAccountsContactConflict
	}
	if err != nil {
		return false, err
	}
	if operation != m.ID || hash != accountsMessageHash(m) || deleting || completed != "" || status != StatusActive && status != StatusNoDomain && status != StatusEmailUnverified {
		return false, ErrAccountsContactConflict
	}
	column := "contact_email"
	if pending != "" {
		contact = pending
		column = "pending_email"
	}
	recipient, err := s.decryptPrivateText(contact, "members", column, m.DID)
	if err != nil || recipient != m.To {
		return false, ErrAccountsContactConflict
	}
	return applied != 0, nil
}
