// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"fmt"
)

// migrateConsumedConsoleTickets creates the durable replay table for one-shot
// build-console handoff tickets. It is additive,
// standalone DDL that depends on no other table, so migrate runs it before the
// completed-schema fast path, following the migrateMessageCategory precedent,
// and it needs no schema-version bump: an older binary ignores the table.
func (s *Store) migrateConsumedConsoleTickets() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS consumed_console_tickets (
			jti        TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_consumed_console_tickets_expiry
			ON consumed_console_tickets(expires_at);
	`); err != nil {
		return fmt.Errorf("create consumed_console_tickets: %w", err)
	}
	return nil
}
