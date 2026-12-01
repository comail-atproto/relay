// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"testing"
	"time"
)

func TestMemberMailHoldsAppearInSuspendedReads(t *testing.T) {
	s := preparedTestStore(t, nil)
	const stamp = "2026-09-01T12:00:00Z"
	reasons := map[string]string{"bounce": "bounce rate too high", "sentinel": "sentinel:red:volume_spike", "operator": "operator review"}
	if _, err := s.accountFixture().Exec(`INSERT INTO members(did, status, suspend_reason, created_at, updated_at) VALUES
		('bounce', 'active', '', '', ?), ('sentinel', 'active', '', '', ?), ('operator', 'suspended', ?, '', ?)`,
		stamp, stamp, reasons["operator"], stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO member_mail_holds(member_did, source, reason, held_at) VALUES
		('bounce', 'bounce', ?, ?), ('sentinel', 'sentinel', ?, ?)`,
		reasons["bounce"], stamp, reasons["sentinel"], stamp); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSuspendedMembersWithDomainsPage(t.Context(), false, time.Time{}, "", 10)
	if err != nil || len(rows) != len(reasons) {
		t.Fatalf("suspended list = %+v, %v", rows, err)
	}
	for _, row := range rows {
		if row.SuspendReason != reasons[row.DID] || formatTime(row.UpdatedAt) != stamp {
			t.Errorf("suspended member %s = %q, %v", row.DID, row.SuspendReason, row.UpdatedAt)
		}
	}
	active, suspended, pending, err := s.MemberCountsByStatus(t.Context())
	if err != nil || active != 0 || suspended != 3 || pending != 0 {
		t.Errorf("member counts = %d, %d, %d, %v", active, suspended, pending, err)
	}
}
