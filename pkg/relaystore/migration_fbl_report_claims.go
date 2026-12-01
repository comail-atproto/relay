// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

// migrateFBLReportClaims runs before the schema-completion fast path so an
// already-current database receives the replay table without a version bump.
func (s *Store) migrateFBLReportClaims() error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("begin FBL report claims migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS fbl_report_claims (
		member_did TEXT NOT NULL,
		message_id_hash TEXT NOT NULL,
		recipient_hash TEXT NOT NULL DEFAULT '',
		claimed_at TEXT NOT NULL,
		PRIMARY KEY (member_did, message_id_hash, recipient_hash)
	)`); err != nil {
		return fmt.Errorf("create FBL report claims table: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit FBL report claims migration: %w", err)
	}
	return nil
}
