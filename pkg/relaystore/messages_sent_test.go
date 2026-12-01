// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestListSentEmailsForMember_ScopingAndOrdering(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for _, did := range []string{"did:plc:sent-a", "did:plc:sent-b"} {
		if err := s.InsertMember(ctx, &Member{
			DID: did, Status: StatusActive,
			HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember %s: %v", did, err)
		}
	}

	// Member A: three messages with distinct timestamps + statuses.
	type seed struct {
		mid    string
		status string
		age    time.Duration
	}
	seeds := []seed{
		{"<a-oldest@x>", MsgBounced, 3 * time.Hour},
		{"<a-middle@x>", MsgFailed, 2 * time.Hour},
		{"<a-newest@x>", MsgSent, 1 * time.Hour},
	}
	for _, sd := range seeds {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: "did:plc:sent-a", FromAddr: "a@x.test", ToAddr: "b@y.test",
			MessageID: sd.mid, Status: sd.status, SMTPCode: 250,
			CreatedAt: now.Add(-sd.age),
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", sd.mid, err)
		}
	}
	// Member B: one message that must never surface for A.
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: "did:plc:sent-b", FromAddr: "c@x.test", ToAddr: "d@y.test",
		MessageID: "<b-only@x>", Status: MsgSent, CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage b: %v", err)
	}

	got, err := s.ListSentEmailsForMember(ctx, "did:plc:sent-a", SentEmailsFilter{}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d rows, want 3 (no cross-DID leak of member B)", len(got))
	}
	wantOrder := []string{"<a-newest@x>", "<a-middle@x>", "<a-oldest@x>"}
	for i, w := range wantOrder {
		if got[i].MessageID != w {
			t.Errorf("row %d = %q, want %q (newest-first)", i, got[i].MessageID, w)
		}
		if got[i].MemberDID != "did:plc:sent-a" {
			t.Errorf("row %d member_did = %q, want did:plc:sent-a (DID scoping)", i, got[i].MemberDID)
		}
	}
}

func TestListSentEmailsForMember_Pagination(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:sent-page"

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	// 5 messages, newest is index 0 (largest age offset = oldest).
	for i := 0; i < 5; i++ {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "a@x.test", ToAddr: "b@y.test",
			MessageID: fmt.Sprintf("<page-%d@x>", i), Status: MsgSent,
			CreatedAt: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	page1, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 2, 0)
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(page1) != 2 {
		t.Fatalf("page1 len = %d, want 2", len(page1))
	}
	page2, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 2, 2)
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2 len = %d, want 2", len(page2))
	}
	// Newest is <page-4@x>; page1 should be {4,3}, page2 {2,1}.
	if page1[0].MessageID != "<page-4@x>" || page1[1].MessageID != "<page-3@x>" {
		t.Errorf("page1 = [%s, %s], want [<page-4@x>, <page-3@x>]", page1[0].MessageID, page1[1].MessageID)
	}
	if page2[0].MessageID != "<page-2@x>" || page2[1].MessageID != "<page-1@x>" {
		t.Errorf("page2 = [%s, %s], want [<page-2@x>, <page-1@x>]", page2[0].MessageID, page2[1].MessageID)
	}

	// limit <= 0 defaults to 50; offset < 0 floors at 0.
	all, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 0, -5)
	if err != nil {
		t.Fatalf("default-limit: %v", err)
	}
	if len(all) != 5 {
		t.Errorf("default-limit returned %d, want all 5", len(all))
	}
}

func TestListSentEmailsForMember_EmptyIsNonNil(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sent-empty"
	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	got, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember: %v", err)
	}
	if got == nil {
		t.Fatal("got nil slice, want non-nil empty")
	}
	if len(got) != 0 {
		t.Errorf("got %d rows, want 0", len(got))
	}
}

func TestListSentEmailsForMember_DomainFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:domfilter"

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	seeds := []struct {
		from string
		mid  string
	}{
		{"a@one.example", "<a-one@x>"},
		{"b@one.example", "<b-one@x>"},
		{"c@two.example", "<c-two@x>"},
	}
	for i, sd := range seeds {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: sd.from, ToAddr: "r@dst.test",
			MessageID: sd.mid, Status: MsgSent,
			CreatedAt: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", sd.mid, err)
		}
	}

	oneRows, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{Domain: "one.example"}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember domain=one.example: %v", err)
	}
	if len(oneRows) != 2 {
		t.Fatalf("domain filter returned %d rows, want 2", len(oneRows))
	}
	for _, m := range oneRows {
		if !strings.HasSuffix(m.FromAddr, "@one.example") {
			t.Errorf("row from_addr=%q, want @one.example domain", m.FromAddr)
		}
	}

	allRows, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember no filter: %v", err)
	}
	if len(allRows) != 3 {
		t.Fatalf("no-filter returned %d rows, want 3", len(allRows))
	}
}

func TestListSentEmailsForMember_StatusFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:statfilter"

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	seeds := []struct {
		status string
		mid    string
	}{
		{MsgSent, "<s-sent@x>"},
		{MsgBounced, "<s-bounced@x>"},
		{MsgFailed, "<s-failed@x>"},
		{MsgQueued, "<s-queued@x>"},
	}
	for i, sd := range seeds {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "a@x.test", ToAddr: "b@y.test",
			MessageID: sd.mid, Status: sd.status,
			CreatedAt: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", sd.mid, err)
		}
	}

	bouncedRows, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{Status: MsgBounced}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember status=bounced: %v", err)
	}
	if len(bouncedRows) != 1 {
		t.Fatalf("status filter returned %d rows, want 1", len(bouncedRows))
	}
	if bouncedRows[0].Status != MsgBounced {
		t.Errorf("row status = %q, want %q", bouncedRows[0].Status, MsgBounced)
	}
}

func TestListSentEmailsForMember_DomainAndStatus(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:bothfilter"

	if err := s.InsertMember(ctx, &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	seeds := []struct {
		from   string
		status string
		mid    string
	}{
		{"a@one.example", MsgSent, "<1@x>"},
		{"b@one.example", MsgBounced, "<2@x>"},
		{"c@two.example", MsgBounced, "<3@x>"},
		{"d@two.example", MsgSent, "<4@x>"},
	}
	for i, sd := range seeds {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: sd.from, ToAddr: "r@dst.test",
			MessageID: sd.mid, Status: sd.status,
			CreatedAt: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %s: %v", sd.mid, err)
		}
	}

	rows, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{Domain: "two.example", Status: MsgBounced}, 50, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember domain+status: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("combined filter returned %d rows, want 1", len(rows))
	}
	if rows[0].MessageID != "<3@x>" {
		t.Errorf("row mid = %q, want <3@x>", rows[0].MessageID)
	}
}

func TestDistinctSentEmailDomainsForMember(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	did := "did:plc:distdomains"
	other := "did:plc:other"

	for _, d := range []string{did, other} {
		if err := s.InsertMember(ctx, &Member{
			DID: d, Status: StatusActive,
			HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember %s: %v", d, err)
		}
	}

	seeds := []struct {
		did  string
		from string
	}{
		{did, "a@two.example"},
		{did, "b@one.example"},
		{did, "c@one.example"},
		{other, "d@three.example"},
	}
	for i, sd := range seeds {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: sd.did, FromAddr: sd.from, ToAddr: "r@dst.test",
			MessageID: fmt.Sprintf("<dist-%d@x>", i), Status: MsgSent,
			CreatedAt: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	got, err := s.DistinctSentEmailDomainsForMember(ctx, did)
	if err != nil {
		t.Fatalf("DistinctSentEmailDomainsForMember: %v", err)
	}
	want := []string{"one.example", "two.example"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("got[%d] = %q, want %q", i, got[i], w)
		}
	}

	empty, err := s.DistinctSentEmailDomainsForMember(ctx, "did:plc:nobody")
	if err != nil {
		t.Fatalf("DistinctSentEmailDomainsForMember nobody: %v", err)
	}
	if empty == nil {
		t.Fatal("got nil slice, want non-nil empty")
	}
	if len(empty) != 0 {
		t.Errorf("got %d domains for member with no messages, want 0", len(empty))
	}
}
