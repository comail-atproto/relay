// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"encoding/hex"
	"errors"
	"strings"
)

var ErrAccountsContactConflict = errors.New("account contact operation conflicts with current state")

func (s *Store) migrateAccountsMailReceipts() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS accounts_mail_receipts(id TEXT PRIMARY KEY,digest TEXT NOT NULL,did TEXT NOT NULL,created_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS accounts_mail_receipts_created ON accounts_mail_receipts(created_at);`)
	return err
}
func validContactOperation(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == 32 && value == strings.ToLower(value)
}
