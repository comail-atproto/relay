// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestDeliveryHealth(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Empty store: zero count, zero times.
	dh, err := s.DeliveryHealth(ctx)
	if err != nil {
		t.Fatalf("DeliveryHealth empty: %v", err)
	}
	if dh.Deferred != 0 || !dh.OldestUndeliveredAt.IsZero() || !dh.OldestPendingMemberAt.IsZero() {
		t.Fatalf("empty store = %+v, want zeroes", dh)
	}

	if err := s.InsertMember(ctx, &Member{DID: "did:plc:m", Status: StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember active: %v", err)
	}
	// A pending member (older) + a newer pending member: oldest wins.
	pendOld := now.Add(-3 * time.Hour)
	pendNew := now.Add(-1 * time.Hour)
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:pold", Status: StatusPending, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: pendOld, UpdatedAt: pendOld}); err != nil {
		t.Fatalf("InsertMember pending old: %v", err)
	}
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:pnew", Status: StatusPending, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: pendNew, UpdatedAt: pendNew}); err != nil {
		t.Fatalf("InsertMember pending new: %v", err)
	}

	// Messages: one sent (ignored), two deferred, one queued. Oldest
	// undelivered is the queued one below.
	mk := func(mid, status string, age time.Duration) {
		t.Helper()
		if _, err := s.InsertMessage(ctx, &Message{MemberDID: "did:plc:m", FromAddr: "a@x", ToAddr: "b@y", MessageID: mid, Status: status, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatalf("InsertMessage %s: %v", mid, err)
		}
	}
	mk("<sent@x>", MsgSent, 10*time.Hour) // older but terminal: must NOT be the oldest-undelivered
	mk("<defer1@x>", MsgDeferred, 2*time.Hour)
	mk("<defer2@x>", MsgDeferred, 4*time.Hour)
	mk("<queued@x>", MsgQueued, 5*time.Hour) // oldest non-terminal

	dh, err = s.DeliveryHealth(ctx)
	if err != nil {
		t.Fatalf("DeliveryHealth: %v", err)
	}
	if dh.Deferred != 2 {
		t.Fatalf("deferred = %d, want 2", dh.Deferred)
	}
	if want := now.Add(-5 * time.Hour); !dh.OldestUndeliveredAt.Equal(want) {
		t.Fatalf("oldest undelivered = %v, want %v (the queued msg, not the older sent one)", dh.OldestUndeliveredAt, want)
	}
	if !dh.OldestPendingMemberAt.Equal(pendOld) {
		t.Fatalf("oldest pending member = %v, want %v", dh.OldestPendingMemberAt, pendOld)
	}
}
