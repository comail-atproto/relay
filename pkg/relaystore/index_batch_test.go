// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

// TestPerfIndexBatch_Exists pins the #1290 admin-table performance indexes:
// migrate() must create each one (a typo'd column would also fail migrate
// outright, crashing every other store test — this names them explicitly).
func TestPerfIndexBatch_Exists(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	for _, name := range []string{
		"idx_members_status_created",
		"idx_messages_status_created",
		"idx_feedback_events_msg_member",
		"idx_suppressions_created",
		"idx_dmarc_reports_date_begin",
	} {
		var got string
		if err := s.db.QueryRowContext(context.Background(),
			`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, name,
		).Scan(&got); err != nil {
			t.Errorf("expected index %s to exist after migrate: %v", name, err)
		}
	}
}
