// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"testing"
)

func TestAssignSupportTierRejectsDeletingMember(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := t.Context()
	const did = "did:plc:support-deleting"
	if _, err := s.accountFixture().Exec(`INSERT INTO members(did, status, suspend_reason, created_at, updated_at)
		VALUES (?, 'active', '', '', '')`, did); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignSupportTier(ctx, did, "priority", "operator", "agreed support policy"); err != nil {
		t.Fatal(err)
	}
	if tier, err := s.GetSupportTier(ctx, did); err != nil || tier != "priority" {
		t.Fatalf("tier = %q, %v", tier, err)
	}

	// Deletion requested: assignment must be rejected and leave the tier alone.
	if _, err := s.accountFixture().Exec(`UPDATE members SET deletion_requested_at='2026-12-01T00:00:00Z' WHERE did=?`, did); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignSupportTier(ctx, did, "enterprise-support", "operator", "late assignment"); !errors.Is(err, ErrAccountDeleting) {
		t.Fatalf("deletion-requested assignment err = %v, want ErrAccountDeleting", err)
	}

	// Cleanup started: assignment must still be rejected.
	if _, err := s.accountFixture().Exec(`UPDATE members SET deletion_requested_at='',
		deletion_operation_id='op-1', deletion_kind='delete', deletion_cleanup_started_at='2026-12-01T01:00:00Z'
		WHERE did=?`, did); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignSupportTier(ctx, did, "enterprise-support", "operator", "late assignment"); !errors.Is(err, ErrAccountDeleting) {
		t.Fatalf("cleanup-started assignment err = %v, want ErrAccountDeleting", err)
	}

	// Cleanup removes the tier row; a retry must not recreate it. The cleanup
	// receipt makes retries skip re-deleting, so a recreated row would stick.
	if _, err := s.db.Exec(`DELETE FROM member_support_tiers WHERE member_did=?`, did); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignSupportTier(ctx, did, "enterprise-support", "operator", "late assignment"); err == nil {
		t.Fatal("assignment after cleanup recreated a deleted member's support tier")
	}
	if tier, err := s.GetSupportTier(ctx, did); err != nil || tier != "community" {
		t.Fatalf("tier after cleanup = %q, %v, want community default", tier, err)
	}

	// Member gone entirely: still rejected.
	if _, err := s.accountFixture().Exec(`DELETE FROM members WHERE did=?`, did); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignSupportTier(ctx, did, "priority", "operator", "late assignment"); err == nil {
		t.Fatal("assignment for deleted member succeeded")
	}
	if tier, err := s.GetSupportTier(ctx, did); err != nil || tier != "community" {
		t.Fatalf("tier for deleted member = %q, %v, want community default", tier, err)
	}
}
