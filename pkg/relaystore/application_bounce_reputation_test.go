// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"reflect"
	"testing"
	"time"
)

func TestApplicationBounce_LateDSNPreservesReputationMetrics(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatus(t.Context(), id, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	before, err := s.GetMessage(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().UTC().Add(-time.Hour)
	total, bounced, err := s.GetMessageCounts(t.Context(), m.MemberDID, since)
	if err != nil {
		t.Fatal(err)
	}
	domainTotal, domainBounced, err := s.GetMessageCountsForDomain(t.Context(), m.MemberDID, "forum.test", since)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		matched, err := s.RecordApplicationDSN(t.Context(), m.MemberDID, m.ToAddr, m.MessageID, "5.7.1", "policy rejection")
		if err != nil || !matched {
			t.Fatalf("matched=%t err=%v", matched, err)
		}
	}
	after, err := s.GetMessage(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("late DSN changed message accounting: before=%+v after=%+v", before, after)
	}
	aTotal, aBounced, err := s.GetMessageCounts(t.Context(), m.MemberDID, since)
	if err != nil || aTotal != total || aBounced != bounced {
		t.Errorf("member counts before=%d/%d after=%d/%d err=%v", total, bounced, aTotal, aBounced, err)
	}
	aDomainTotal, aDomainBounced, err := s.GetMessageCountsForDomain(t.Context(), m.MemberDID, "forum.test", since)
	if err != nil || aDomainTotal != domainTotal || aDomainBounced != domainBounced {
		t.Errorf("domain counts before=%d/%d after=%d/%d err=%v", domainTotal, domainBounced, aDomainTotal, aDomainBounced, err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 1 || reports[0].Status != "5.7.1" {
		t.Fatalf("reports=%+v err=%v", reports, err)
	}
}
