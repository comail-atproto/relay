// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func insertCategoryTestMember(t *testing.T, s *Store, did string) {
	t.Helper()
	if err := s.InsertMember(context.Background(), &Member{
		DID: did, Status: StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember %s: %v", did, err)
	}
}

// TestMessageCategory_RoundTrip pins that the sender's category claim
// survives the insert and every read path (#542): the point of the column
// is that the claim is no longer discarded after the policy decision.
func TestMessageCategory_RoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:cattest"
	insertCategoryTestMember(t, s, did)

	tagged, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@example.com", ToAddr: "user@gmail.com",
		MessageID: "<tagged@example.com>", Status: MsgQueued,
		CreatedAt: time.Now().UTC(), Category: "mfa-otp",
	})
	if err != nil {
		t.Fatalf("InsertMessage tagged: %v", err)
	}
	untagged, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "noreply@example.com", ToAddr: "user@gmail.com",
		MessageID: "<untagged@example.com>", Status: MsgQueued,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("InsertMessage untagged: %v", err)
	}

	got, err := s.GetMessage(ctx, tagged)
	if err != nil || got == nil {
		t.Fatalf("GetMessage tagged: %v", err)
	}
	if got.Category != "mfa-otp" {
		t.Errorf("GetMessage tagged Category = %q, want mfa-otp", got.Category)
	}
	got, err = s.GetMessage(ctx, untagged)
	if err != nil || got == nil {
		t.Fatalf("GetMessage untagged: %v", err)
	}
	if got.Category != "" {
		t.Errorf("GetMessage untagged Category = %q, want empty", got.Category)
	}

	byID, err := s.GetMessageByMessageID(ctx, "<tagged@example.com>")
	if err != nil || byID == nil {
		t.Fatalf("GetMessageByMessageID: %v", err)
	}
	if byID.Category != "mfa-otp" {
		t.Errorf("GetMessageByMessageID Category = %q, want mfa-otp", byID.Category)
	}

	rows, err := s.ListSentEmailsForMember(ctx, did, SentEmailsFilter{}, 10, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember: %v", err)
	}
	want := map[string]string{"<tagged@example.com>": "mfa-otp", "<untagged@example.com>": ""}
	if len(rows) != len(want) {
		t.Fatalf("ListSentEmailsForMember rows = %d, want %d", len(rows), len(want))
	}
	for _, r := range rows {
		if r.Category != want[r.MessageID] {
			t.Errorf("row %s Category = %q, want %q", r.MessageID, r.Category, want[r.MessageID])
		}
	}
}

// TestListMessageCategoryVolume pins the query behind "which members send
// transactional-tagged mail, and how much" (#542): per-member, per-claim
// counts, largest first, untagged included as the empty string so a member's
// transactional share can be read against their total, test sends and rows
// older than the window excluded.
func TestListMessageCategoryVolume(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const a, b = "did:plc:volume-a", "did:plc:volume-b"
	insertCategoryTestMember(t, s, a)
	insertCategoryTestMember(t, s, b)

	now := time.Now().UTC()
	n := 0
	insert := func(did, category string, at time.Time, isTest bool) {
		t.Helper()
		n++
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "noreply@example.com", ToAddr: "user@gmail.com",
			MessageID: fmt.Sprintf("<vol-%d@example.com>", n), Status: MsgSent,
			CreatedAt: at, Category: category, IsTest: isTest,
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", n, err)
		}
	}
	for i := 0; i < 3; i++ {
		insert(a, "mfa-otp", now.Add(-time.Duration(i)*time.Minute), false)
	}
	insert(a, "", now, false)
	insert(a, "", now, false)
	insert(b, "bulk", now, false)
	insert(a, "mfa-otp", now, true)                     // relay test send: excluded
	insert(a, "mfa-otp", now.Add(-48*time.Hour), false) // outside the window: excluded

	got, err := s.ListMessageCategoryVolume(ctx, now.Add(-24*time.Hour), 0)
	if err != nil {
		t.Fatalf("ListMessageCategoryVolume: %v", err)
	}
	want := []MessageCategoryVolume{
		{MemberDID: a, Category: "mfa-otp", Count: 3},
		{MemberDID: a, Category: "", Count: 2},
		{MemberDID: b, Category: "bulk", Count: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ListMessageCategoryVolume = %+v, want %+v", got, want)
	}

	top, err := s.ListMessageCategoryVolume(ctx, now.Add(-24*time.Hour), 1)
	if err != nil {
		t.Fatalf("ListMessageCategoryVolume limit=1: %v", err)
	}
	if len(top) != 1 || top[0] != want[0] {
		t.Errorf("ListMessageCategoryVolume limit=1 = %+v, want [%+v]", top, want[0])
	}
}
