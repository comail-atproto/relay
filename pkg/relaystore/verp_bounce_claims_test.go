// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestClaimVERPBounce_ReplayCountsOnce pins bounce replay protection at
// the storage layer: the same signed bounce tuple can be claimed exactly once.
func TestClaimVERPBounce_ReplayCountsOnce(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	claim := VERPBounceClaim{
		MemberDID:     "did:plc:replayvictim",
		RecipientHash: "0123456789abcdef",
		IssuedDay:     "BJ5Q",
		BounceClass:   "hard",
	}

	var firsts int
	for i := 0; i < 5; i++ {
		first, err := s.ClaimVERPBounce(t.Context(), claim, now.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatalf("ClaimVERPBounce #%d: %v", i, err)
		}
		if first {
			firsts++
		}
	}
	if firsts != 1 {
		t.Fatalf("replayed claim counted %d times, want 1", firsts)
	}

	// Each component of the key is significant: a different recipient,
	// issue day, bounce class or member is a distinct bounce.
	for name, other := range map[string]VERPBounceClaim{
		"recipient": {claim.MemberDID, "fedcba9876543210", claim.IssuedDay, claim.BounceClass},
		"day":       {claim.MemberDID, claim.RecipientHash, "BJ5R", claim.BounceClass},
		"class":     {claim.MemberDID, claim.RecipientHash, claim.IssuedDay, "soft"},
		"member":    {"did:plc:someoneelse", claim.RecipientHash, claim.IssuedDay, claim.BounceClass},
	} {
		first, err := s.ClaimVERPBounce(t.Context(), other, now)
		if err != nil {
			t.Fatalf("ClaimVERPBounce(%s): %v", name, err)
		}
		if !first {
			t.Errorf("distinct %s was treated as a replay", name)
		}
	}
}

// TestClaimVERPBounce_ConcurrentReplaysCountOnce races many claims for the
// same tuple; the unique key must let exactly one through.
func TestClaimVERPBounce_ConcurrentReplaysCountOnce(t *testing.T) {
	s := newTempStore(t)
	now := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	claim := VERPBounceClaim{
		MemberDID:     "did:plc:replayrace",
		RecipientHash: "0123456789abcdef",
		IssuedDay:     "BJ5Q",
		BounceClass:   "hard",
	}

	var firsts atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			first, err := s.ClaimVERPBounce(t.Context(), claim, now)
			if err != nil {
				t.Errorf("ClaimVERPBounce: %v", err)
				return
			}
			if first {
				firsts.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := firsts.Load(); got != 1 {
		t.Fatalf("concurrent replays counted %d times, want 1", got)
	}
}

// TestClaimVERPBounce_PrunesOnlyExpiredClaims checks that retention keeps a
// claim for as long as its signed address can still verify, and that rows
// past retention are pruned rather than accumulating forever.
func TestClaimVERPBounce_PrunesOnlyExpiredClaims(t *testing.T) {
	s := testStore(t)
	start := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	claim := VERPBounceClaim{
		MemberDID:     "did:plc:replayprune",
		RecipientHash: "0123456789abcdef",
		IssuedDay:     "BJ4Z",
		BounceClass:   "hard",
	}
	if first, err := s.ClaimVERPBounce(t.Context(), claim, start); err != nil || !first {
		t.Fatalf("initial claim = %v, %v; want true, nil", first, err)
	}

	// 30 days later the address may still verify: the claim must hold.
	if first, err := s.ClaimVERPBounce(t.Context(), claim, start.Add(30*24*time.Hour)); err != nil || first {
		t.Fatalf("claim within retention = %v, %v; want false, nil", first, err)
	}

	// A later, unrelated claim past retention prunes the stale row.
	later := start.Add(VERPBounceClaimRetention + time.Hour)
	other := claim
	other.RecipientHash = "fedcba9876543210"
	if _, err := s.ClaimVERPBounce(t.Context(), other, later); err != nil {
		t.Fatalf("later claim: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM verp_bounce_claims WHERE recipient_hash = ?`, claim.RecipientHash).Scan(&n); err != nil {
		t.Fatalf("count claims: %v", err)
	}
	if n != 0 {
		t.Fatalf("expired claim rows = %d, want 0", n)
	}
}

// TestClaimVERPBounce_RejectsIncompleteClaim keeps a caller bug from
// collapsing unrelated bounces onto one empty key.
func TestClaimVERPBounce_RejectsIncompleteClaim(t *testing.T) {
	s := testStore(t)
	if _, err := s.ClaimVERPBounce(t.Context(), VERPBounceClaim{MemberDID: "did:plc:x"}, time.Now()); err == nil {
		t.Fatal("incomplete claim accepted")
	}
}

// TestVERPBounceClaimsUpgradeIncompleteSchema reproduces a database completed
// with a missing claims table and checks that startup repairs it.
func TestVERPBounceClaimsUpgradeIncompleteSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	s, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE schema_version SET binary_marker = ''; DROP TABLE verp_bounce_claims`); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, obj := range []struct{ kind, name string }{
		{"table", "verp_bounce_claims"},
		{"index", "idx_verp_bounce_claims_claimed"},
	} {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name = ?`, obj.kind, obj.name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("incomplete schema is missing %s %s", obj.kind, obj.name)
		}
	}
}

// TestDeleteMember_PurgesVERPBounceClaims keeps claim rows from outliving
// the member on either delete path.
func TestDeleteMember_PurgesVERPBounceClaims(t *testing.T) {
	for name, del := range map[string]func(*Store, string) error{
		"DeleteMember":          func(s *Store, did string) error { return s.DeleteMember(t.Context(), did) },
		"DeleteMemberOwnership": func(s *Store, did string) error { return s.DeleteMemberOwnership(t.Context(), did) },
	} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			const did = "did:plc:replaydelete"
			insertCategoryTestMember(t, s, did)
			if _, err := s.ClaimVERPBounce(t.Context(), VERPBounceClaim{
				MemberDID: did, RecipientHash: "0123456789abcdef", IssuedDay: "BJ5Q", BounceClass: "hard",
			}, time.Now().UTC()); err != nil {
				t.Fatalf("ClaimVERPBounce: %v", err)
			}
			if err := del(s, did); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got := countRows(t, s, "verp_bounce_claims", "member_did", did); got != 0 {
				t.Fatalf("verp_bounce_claims rows after %s = %d, want 0", name, got)
			}
		})
	}
}
