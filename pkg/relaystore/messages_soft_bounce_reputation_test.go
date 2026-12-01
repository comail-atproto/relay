// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestReputationCounts_OnlyPermanentSMTPFailures pins #2194 across every
// store read used by member, domain, and global reputation enforcement.
// Terminal soft failures remain in the denominator and diagnostics.
func TestReputationCounts_OnlyPermanentSMTPFailures(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did, domain := "did:plc:softbounce2194", "severity.example.com"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC()

	for i, tc := range []struct {
		status string
		code   int
	}{
		{MsgSent, 250},
		{MsgBounced, 0},
		{MsgBounced, 450},
		{MsgBounced, 550},
	} {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did,
			FromAddr:  "sender@" + domain,
			ToAddr:    "recipient@example.net",
			MessageID: fmt.Sprintf("<severity-%d@%s>", i, domain),
			Status:    tc.status,
			SMTPCode:  tc.code,
			CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	since := now.Add(-time.Hour)
	for name, read := range map[string]func() (int64, int64, error){
		"member": func() (int64, int64, error) {
			return s.GetMessageCounts(ctx, did, since)
		},
		"domain": func() (int64, int64, error) {
			return s.GetMessageCountsForDomain(ctx, did, domain, since)
		},
		"global": func() (int64, int64, error) {
			return s.AllMembersMessageCounts(ctx, since)
		},
	} {
		t.Run(name, func(t *testing.T) {
			total, hard, err := read()
			if err != nil {
				t.Fatalf("read counts: %v", err)
			}
			if total != 4 || hard != 1 {
				t.Errorf("counts = %d terminal / %d hard, want 4/1", total, hard)
			}
		})
	}

	daily, err := s.GetDailyBounceCountsForDomain(ctx, did, domain, 14)
	if err != nil {
		t.Fatalf("GetDailyBounceCountsForDomain: %v", err)
	}
	if got := daily[len(daily)-1]; got != 1 {
		t.Errorf("today hard-bounce bucket = %d, want 1", got)
	}

	breakdown, err := s.GetBounceBreakdownForDomain(ctx, did, domain, since)
	if err != nil {
		t.Fatalf("GetBounceBreakdownForDomain: %v", err)
	}
	if breakdown.Permanent != 1 || breakdown.Transient != 1 || breakdown.Unknown != 1 {
		t.Errorf("diagnostic breakdown = %+v, want permanent/transient/unknown = 1/1/1", breakdown)
	}
}
