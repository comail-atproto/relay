// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestListSuspendedMembersWithDomains(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	mk := func(did, status string, updated time.Time) {
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: status, HourlyLimit: 50, DailyLimit: 500,
			CreatedAt: t0.Add(-24 * time.Hour), UpdatedAt: updated,
		}); err != nil {
			t.Fatalf("insert %s: %v", did, err)
		}
	}
	mk("did:plc:active1", StatusActive, t0)
	mk("did:plc:susp-old", StatusSuspended, t0.Add(-2*time.Hour))
	mk("did:plc:susp-new", StatusSuspended, t0.Add(-1*time.Minute))

	got, err := s.ListSuspendedMembersWithDomains(ctx)
	if err != nil {
		t.Fatalf("list suspended: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d suspended, want 2 (active must be excluded)", len(got))
	}
	if got[0].DID != "did:plc:susp-new" || got[1].DID != "did:plc:susp-old" {
		t.Errorf("order = [%s, %s], want newest-suspended first [susp-new, susp-old]", got[0].DID, got[1].DID)
	}
}

func TestListMembersWithDomainsByDIDs(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for _, d := range []string{"did:plc:a", "did:plc:b", "did:plc:c"} {
		if err := s.InsertMember(ctx, &Member{
			DID: d, Status: StatusActive, HourlyLimit: 50, DailyLimit: 500,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("insert %s: %v", d, err)
		}
	}

	got, err := s.ListMembersWithDomainsByDIDs(ctx, []string{"did:plc:a", "did:plc:c"})
	if err != nil {
		t.Fatalf("by dids: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d, want 2 (only the requested DIDs)", len(got))
	}
	seen := map[string]bool{got[0].DID: true, got[1].DID: true}
	if !seen["did:plc:a"] || !seen["did:plc:c"] || seen["did:plc:b"] {
		t.Errorf("returned DIDs = %v, want exactly a + c", seen)
	}

	none, err := s.ListMembersWithDomainsByDIDs(ctx, nil)
	if err != nil {
		t.Fatalf("empty dids: %v", err)
	}
	if none != nil {
		t.Errorf("empty input should return nil, got %d rows", len(none))
	}
}

func TestListMembersWithDomainsFiltered(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:alpha", "alpha.example.com")
	insertTestMemberWithDomain(t, s, "did:plc:beta", "beta.example.org")
	if err := s.InsertMember(ctx, &Member{
		DID: "did:plc:suspended1", Status: StatusSuspended, HourlyLimit: 50, DailyLimit: 500,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("insert suspended: %v", err)
	}

	if all, err := s.ListMembersWithDomainsFiltered(ctx, "", ""); err != nil || len(all) != 3 {
		t.Fatalf("unfiltered → %d err %v, want 3", len(all), err)
	}
	if act, _ := s.ListMembersWithDomainsFiltered(ctx, StatusActive, ""); len(act) != 2 {
		t.Errorf("status=active → %d, want 2", len(act))
	}
	if susp, _ := s.ListMembersWithDomainsFiltered(ctx, StatusSuspended, ""); len(susp) != 1 || susp[0].DID != "did:plc:suspended1" {
		t.Errorf("status=suspended → %d, want 1 (suspended1)", len(susp))
	}
	if byDom, _ := s.ListMembersWithDomainsFiltered(ctx, "", "BETA.example"); len(byDom) != 1 || byDom[0].DID != "did:plc:beta" {
		t.Errorf("search=beta domain → %d, want 1 (beta)", len(byDom))
	}
	if byDID, _ := s.ListMembersWithDomainsFiltered(ctx, "", "alpha"); len(byDID) != 1 || byDID[0].DID != "did:plc:alpha" {
		t.Errorf("search=alpha → %d, want 1 (alpha)", len(byDID))
	}
	// Observed OAuth handles are searchable aliases; display code resolves
	// the current handle separately.
	if err := s.RecordOAuthSignin(ctx, &OAuthSignin{
		DID:       "did:plc:beta",
		Handle:    "Beta.User.Example",
		Flow:      OAuthFlowRecovery,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("record beta oauth signin: %v", err)
	}
	if byHandle, _ := s.ListMembersWithDomainsFiltered(ctx, "", "beta.user"); len(byHandle) != 1 || byHandle[0].DID != "did:plc:beta" {
		t.Errorf("search=beta handle → %d, want 1 (beta)", len(byHandle))
	}
	if combo, _ := s.ListMembersWithDomainsFiltered(ctx, StatusActive, "beta"); len(combo) != 1 {
		t.Errorf("active+beta → %d, want 1", len(combo))
	}
}

// Timestamp ties must paginate without skipping or repeating DIDs.
func TestListMembersWithDomainsFilteredPage_Keyset(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	mk := func(did string, at time.Time) {
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusActive, HourlyLimit: 50, DailyLimit: 500,
			CreatedAt: at, UpdatedAt: at,
		}); err != nil {
			t.Fatalf("insert %s: %v", did, err)
		}
	}
	mk("did:plc:a", t0)
	mk("did:plc:b", t0.Add(time.Minute))
	mk("did:plc:c", t0.Add(2*time.Minute)) // c + d share a timestamp →
	mk("did:plc:d", t0.Add(2*time.Minute)) // did tie-break: c before d
	mk("did:plc:e", t0.Add(3*time.Minute))

	page := func(hasCur bool, ct time.Time, did string) []MemberWithDomainSummary {
		got, err := s.ListMembersWithDomainsFilteredPage(ctx, "", "", hasCur, ct, did, 2)
		if err != nil {
			t.Fatalf("page: %v", err)
		}
		return got
	}

	p1 := page(false, time.Time{}, "")
	if len(p1) != 2 || p1[0].DID != "did:plc:a" || p1[1].DID != "did:plc:b" {
		t.Fatalf("page1 = %v, want [a b]", []string{p1[0].DID, p1[1].DID})
	}
	last := p1[len(p1)-1]
	p2 := page(true, last.CreatedAt, last.DID)
	if len(p2) != 2 || p2[0].DID != "did:plc:c" || p2[1].DID != "did:plc:d" {
		t.Fatalf("page2 = %v, want [c d] (same-timestamp tie-break)", []string{p2[0].DID, p2[1].DID})
	}
	last = p2[len(p2)-1]
	p3 := page(true, last.CreatedAt, last.DID)
	if len(p3) != 1 || p3[0].DID != "did:plc:e" {
		t.Fatalf("page3 = %v, want [e] (cursor past the c/d tie must not re-emit c/d)", p3)
	}
}

// Descending timestamp ties must retain the descending DID order.
func TestListSuspendedMembersWithDomainsPage_Keyset(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Second)
	mk := func(did string, upd time.Time) {
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusSuspended, HourlyLimit: 50, DailyLimit: 500,
			CreatedAt: t0, UpdatedAt: upd,
		}); err != nil {
			t.Fatalf("insert %s: %v", did, err)
		}
	}
	// updated_at DESC, did DESC ⇒ order: sa(+3), sc(+2), sb(+2), sd(+1).
	mk("did:plc:sa", t0.Add(3*time.Minute))
	mk("did:plc:sb", t0.Add(2*time.Minute)) // sb + sc share an updated_at →
	mk("did:plc:sc", t0.Add(2*time.Minute)) // did DESC: sc before sb
	mk("did:plc:sd", t0.Add(time.Minute))

	page := func(hasCur bool, ut time.Time, did string) []MemberWithDomainSummary {
		got, err := s.ListSuspendedMembersWithDomainsPage(ctx, hasCur, ut, did, 2)
		if err != nil {
			t.Fatalf("page: %v", err)
		}
		return got
	}
	p1 := page(false, time.Time{}, "")
	if len(p1) != 2 || p1[0].DID != "did:plc:sa" || p1[1].DID != "did:plc:sc" {
		t.Fatalf("page1 = %v, want [sa sc]", []string{p1[0].DID, p1[1].DID})
	}
	last := p1[len(p1)-1]
	p2 := page(true, last.UpdatedAt, last.DID)
	if len(p2) != 2 || p2[0].DID != "did:plc:sb" || p2[1].DID != "did:plc:sd" {
		t.Fatalf("page2 = %v, want [sb sd] (same-updated_at tie-break)", []string{p2[0].DID, p2[1].DID})
	}
	last = p2[len(p2)-1]
	if p3 := page(true, last.UpdatedAt, last.DID); len(p3) != 0 {
		t.Fatalf("page3 = %v, want [] (no more suspended)", p3)
	}
}
