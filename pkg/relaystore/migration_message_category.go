// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

// migrateMessageCategory also runs before the completed-schema fast path.
// Existing schema-v15 stores predate category attribution; legacy rows keep an
// empty claim. Column and index creation commit together, and a retry repairs
// an index missing from an interrupted deployment of an earlier binary.
func (s *Store) migrateMessageCategory() error {
	var exists int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'messages'`).Scan(&exists); err != nil {
		return fmt.Errorf("inspect messages table: %w", err)
	}
	if exists == 0 {
		// Fresh stores create the table later in migrate and call us again.
		return nil
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("begin message category migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var columns int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'category'`).Scan(&columns); err != nil {
		return fmt.Errorf("inspect message category column: %w", err)
	}
	if columns == 0 {
		if _, err := tx.Exec(`ALTER TABLE messages ADD COLUMN category TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add category column: %w", err)
		}
	}
	if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_messages_category ON messages(category, created_at)`); err != nil {
		return fmt.Errorf("create category index: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit message category migration: %w", err)
	}
	return nil
}
