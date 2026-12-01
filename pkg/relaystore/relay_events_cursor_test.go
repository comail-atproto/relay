// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// seedCursorEvent inserts one relay_event for cursor-pagination tests.
// kafkaOffset must be unique per call (the table's dedup primitive).
func seedCursorEvent(t *testing.T, s *Store, kafkaOffset int64, did, actionName, deliveryStatus string, ts time.Time) {
	t.Helper()
	if err := s.InsertRelayEvent(context.Background(), &RelayEvent{
		ActionID:        kafkaOffset,
		KafkaOffset:     kafkaOffset,
		IngestedAt:      ts,
		EventTimestamp:  ts,
		ActionName:      actionName,
		EventType:       actionName,
		SenderDID:       did,
		SenderDomain:    "sender.example.test",
		RecipientDomain: "gmail.com",
		DeliveryStatus:  deliveryStatus,
		Raw:             `{}`,
	}); err != nil {
		t.Fatalf("InsertRelayEvent offset=%d: %v", kafkaOffset, err)
	}
}

// TestListRelayEventsByCursor_FailClosed asserts the query returns zero
// rows when either the scope (SenderDID) or the selector set is empty.
// This is the #1 cross-tenant safety invariant: a caller that forgets
// to scope must get nothing, never every member's events.
func TestListRelayEventsByCursor_FailClosed(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	seedCursorEvent(t, s, 1, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "delivery_result", "sent", base)

	// Empty SenderDID — must be fail-closed even with valid selectors.
	got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		Selectors: []EventTypeSelector{{ActionName: "delivery_result"}},
	})
	if err != nil {
		t.Fatalf("empty did query: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("empty SenderDID returned %d rows, want 0 (fail-closed)", len(got))
	}

	// Empty selectors — must be fail-closed even with a valid DID, so
	// internal event types never leak.
	got, err = s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if err != nil {
		t.Fatalf("empty selector query: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("empty selectors returned %d rows, want 0 (fail-closed)", len(got))
	}
}

// TestListRelayEventsByCursor_MemberScoping proves a query scoped to one
// DID never returns another DID's events.
func TestListRelayEventsByCursor_MemberScoping(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	const didA = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const didB = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"

	seedCursorEvent(t, s, 1, didA, "delivery_result", "sent", base)
	seedCursorEvent(t, s, 2, didB, "delivery_result", "sent", base)
	seedCursorEvent(t, s, 3, didB, "complaint_received", "", base)

	got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID: didA,
		Selectors: []EventTypeSelector{
			{ActionName: "delivery_result"},
			{ActionName: "complaint_received"},
		},
	})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("didA query returned %d rows, want 1", len(got))
	}
	if got[0].SenderDID != didA {
		t.Errorf("returned event for %s, want %s — CROSS-TENANT LEAK", got[0].SenderDID, didA)
	}
}

// TestListRelayEventsByCursor_Selectors confirms the public-vocabulary
// selectors map onto the right rows: delivered = delivery_result+sent,
// bounced = delivery_result+bounced, complained = complaint_received.
// Internal action_names (relay_attempt, member_suspended) are never
// returned.
func TestListRelayEventsByCursor_Selectors(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	seedCursorEvent(t, s, 1, did, "delivery_result", "sent", base.Add(-5*time.Minute))
	seedCursorEvent(t, s, 2, did, "delivery_result", "bounced", base.Add(-4*time.Minute))
	seedCursorEvent(t, s, 3, did, "complaint_received", "", base.Add(-3*time.Minute))
	seedCursorEvent(t, s, 4, did, "relay_attempt", "sent", base.Add(-2*time.Minute))
	seedCursorEvent(t, s, 5, did, "member_suspended", "", base.Add(-1*time.Minute))

	cases := []struct {
		name      string
		selectors []EventTypeSelector
		want      int
	}{
		{"delivered", []EventTypeSelector{{ActionName: "delivery_result", DeliveryStatus: "sent"}}, 1},
		{"bounced", []EventTypeSelector{{ActionName: "delivery_result", DeliveryStatus: "bounced"}}, 1},
		{"complained", []EventTypeSelector{{ActionName: "complaint_received"}}, 1},
		{"all-public", []EventTypeSelector{{ActionName: "delivery_result"}, {ActionName: "complaint_received"}}, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
				SenderDID: did,
				Selectors: tc.selectors,
			})
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if len(got) != tc.want {
				t.Errorf("got %d rows, want %d", len(got), tc.want)
			}
			for _, e := range got {
				if e.ActionName == "relay_attempt" || e.ActionName == "member_suspended" {
					t.Errorf("internal action_name %q leaked into public selector result", e.ActionName)
				}
			}
		})
	}
}

// TestListRelayEventsByCursor_PaginationStableAndTerminates walks the
// full event set in pages of 2 and asserts every event is seen exactly
// once and pagination terminates (a short final page).
func TestListRelayEventsByCursor_PaginationStableAndTerminates(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	const total = 7
	for i := 0; i < total; i++ {
		// All distinct timestamps; newest last so DESC order is well-defined.
		seedCursorEvent(t, s, int64(i+1), did, "delivery_result", "sent", base.Add(time.Duration(i)*time.Minute))
	}

	seen := map[int64]int{}
	var cursorTime time.Time
	var cursorID int64
	hasCursor := false
	pages := 0
	for {
		pages++
		if pages > 100 {
			t.Fatal("pagination did not terminate")
		}
		got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
			SenderDID:  did,
			Selectors:  []EventTypeSelector{{ActionName: "delivery_result"}},
			Limit:      2,
			HasCursor:  hasCursor,
			CursorTime: cursorTime,
			CursorID:   cursorID,
		})
		if err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		if len(got) == 0 {
			break
		}
		for _, e := range got {
			seen[e.ID]++
		}
		last := got[len(got)-1]
		cursorTime, cursorID, hasCursor = last.EventTimestamp, last.ID, true
		if len(got) < 2 {
			break
		}
	}

	if len(seen) != total {
		t.Errorf("saw %d distinct events, want %d", len(seen), total)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("event id=%d seen %d times, want exactly 1", id, n)
		}
	}
}

// TestListRelayEventsByCursor_TieBreakOnID asserts that rows sharing an
// identical event_timestamp paginate without loss using the id
// tie-breaker (the keyset's second sort key).
func TestListRelayEventsByCursor_TieBreakOnID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	ts := time.Now().UTC().Truncate(time.Second)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	// Three events at the SAME timestamp.
	seedCursorEvent(t, s, 1, did, "delivery_result", "sent", ts)
	seedCursorEvent(t, s, 2, did, "delivery_result", "sent", ts)
	seedCursorEvent(t, s, 3, did, "delivery_result", "sent", ts)

	first, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID: did,
		Selectors: []EventTypeSelector{{ActionName: "delivery_result"}},
		Limit:     2,
	})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(first) != 2 {
		t.Fatalf("first page len=%d, want 2", len(first))
	}
	last := first[len(first)-1]
	second, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID:  did,
		Selectors:  []EventTypeSelector{{ActionName: "delivery_result"}},
		Limit:      2,
		HasCursor:  true,
		CursorTime: last.EventTimestamp,
		CursorID:   last.ID,
	})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(second) != 1 {
		t.Fatalf("second page len=%d, want 1 (no loss across equal-timestamp boundary)", len(second))
	}
	if second[0].ID == first[0].ID || second[0].ID == first[1].ID {
		t.Errorf("second page repeated an id from the first page: %d", second[0].ID)
	}
}

// TestListRelayEventsByCursor_Since enforces the inclusive lower bound.
func TestListRelayEventsByCursor_Since(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	seedCursorEvent(t, s, 1, did, "delivery_result", "sent", base.Add(-2*time.Hour))
	seedCursorEvent(t, s, 2, did, "delivery_result", "sent", base.Add(-30*time.Minute))

	got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID: did,
		Selectors: []EventTypeSelector{{ActionName: "delivery_result"}},
		Since:     base.Add(-1 * time.Hour),
	})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("since filter returned %d rows, want 1", len(got))
	}
}

// TestListRelayEventsByCursor_LimitClamp asserts the hard cap at 200.
func TestListRelayEventsByCursor_LimitClamp(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	for i := 0; i < 205; i++ {
		seedCursorEvent(t, s, int64(i+1), did, "delivery_result", "sent", base.Add(time.Duration(i)*time.Second))
	}
	got, err := s.ListRelayEventsByCursor(ctx, ListRelayEventsByCursorFilter{
		SenderDID: did,
		Selectors: []EventTypeSelector{{ActionName: "delivery_result"}},
		Limit:     1000,
	})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(got) != 200 {
		t.Errorf("limit=1000 returned %d rows, want clamp at 200", len(got))
	}
}
