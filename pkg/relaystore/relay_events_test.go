// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestRelayEventsMigrationIdempotent(t *testing.T) {
	s := testStore(t)

	// Re-running migrate on an open DB should be a no-op (idempotent
	// CREATE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS).
	if err := s.migrateRelayEvents(); err != nil {
		t.Fatalf("first re-migrate: %v", err)
	}
	if err := s.migrateRelayEvents(); err != nil {
		t.Fatalf("second re-migrate: %v", err)
	}
}

func TestInsertAndListRelayEvent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	code := 250
	e := &RelayEvent{
		ActionID:           1,
		KafkaOffset:        100,
		IngestedAt:         now,
		EventTimestamp:     now.Add(-time.Minute),
		ActionName:         "relay_attempt",
		EventType:          "relay_attempt",
		SenderDID:          "did:plc:abc123",
		SenderDomain:       "example.com",
		RecipientDomain:    "gmail.com",
		SMTPCode:           &code,
		DeliveryStatus:     "sent",
		RejectReason:       "",
		ContentFingerprint: "abc123def456",
		Verdicts:           []string{"reject"},
		LabelsApplied:      []string{"SenderDID/trusted_sender/1"},
		Raw:                `{"ActionName":"relay_attempt"}`,
	}

	if err := s.InsertRelayEvent(ctx, e); err != nil {
		t.Fatalf("InsertRelayEvent: %v", err)
	}

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event, got %d", len(events))
	}
	got := events[0]
	if got.KafkaOffset != 100 {
		t.Errorf("KafkaOffset = %d, want 100", got.KafkaOffset)
	}
	if got.SenderDID != "did:plc:abc123" {
		t.Errorf("SenderDID = %q, want did:plc:abc123", got.SenderDID)
	}
	if got.SMTPCode == nil || *got.SMTPCode != 250 {
		t.Errorf("SMTPCode = %v, want 250", got.SMTPCode)
	}
	if len(got.Verdicts) != 1 || got.Verdicts[0] != "reject" {
		t.Errorf("Verdicts = %v, want [reject]", got.Verdicts)
	}
	if len(got.LabelsApplied) != 1 || got.LabelsApplied[0] != "SenderDID/trusted_sender/1" {
		t.Errorf("LabelsApplied = %v, want [SenderDID/trusted_sender/1]", got.LabelsApplied)
	}
	if got.ContentFingerprint != "abc123def456" {
		t.Errorf("ContentFingerprint = %q, want abc123def456", got.ContentFingerprint)
	}
}

func TestInsertRelayEventIdempotentOnKafkaOffset(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	e := &RelayEvent{
		ActionID:       1,
		KafkaOffset:    42,
		IngestedAt:     time.Now().UTC(),
		EventTimestamp: time.Now().UTC(),
		ActionName:     "relay_attempt",
		EventType:      "relay_attempt",
		SenderDID:      "did:plc:x",
		Raw:            `{}`,
	}

	if err := s.InsertRelayEvent(ctx, e); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	// Re-insert same offset — INSERT OR IGNORE means it should succeed
	// without creating a duplicate row.
	e.SenderDID = "did:plc:different" // even different payload
	if err := s.InsertRelayEvent(ctx, e); err != nil {
		t.Fatalf("second insert (same offset): %v", err)
	}

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 event after dedup, got %d", len(events))
	}
	// First insert wins — the second was a silent no-op.
	if events[0].SenderDID != "did:plc:x" {
		t.Errorf("SenderDID = %q, want did:plc:x (first-insert-wins)", events[0].SenderDID)
	}
}

func TestListRelayEventsFilterBySenderDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	seed := func(offset int64, did string) {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       offset,
			KafkaOffset:    offset,
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      did,
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed offset=%d did=%s: %v", offset, did, err)
		}
	}
	seed(1, "did:plc:a")
	seed(2, "did:plc:b")
	seed(3, "did:plc:a")

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{SenderDID: "did:plc:a"})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 events for did:plc:a, got %d", len(events))
	}
	for _, e := range events {
		if e.SenderDID != "did:plc:a" {
			t.Errorf("unexpected DID %q in filtered result", e.SenderDID)
		}
	}
}

func TestListRelayEventsFilterByActionName(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for i, name := range []string{"relay_attempt", "delivery_result", "relay_attempt", "relay_rejected"} {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       int64(i + 1),
			KafkaOffset:    int64(i + 1),
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     name,
			EventType:      name,
			SenderDID:      "did:plc:x",
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{ActionName: "relay_attempt"})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 2 {
		t.Errorf("want 2 relay_attempt events, got %d", len(events))
	}
}

// TestListRelayEventsFilterByRecipientAndStatus pins the #1288 recipient_domain
// + delivery_status filters (and that they compose).
func TestListRelayEventsFilterByRecipientAndStatus(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	seed := func(offset int64, rcptDomain, status string) {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID: offset, KafkaOffset: offset,
			IngestedAt: time.Now().UTC(), EventTimestamp: time.Now().UTC(),
			ActionName: "delivery_result", EventType: "delivery_result",
			SenderDID: "did:plc:x", RecipientDomain: rcptDomain, DeliveryStatus: status,
			Raw: `{}`,
		}); err != nil {
			t.Fatalf("seed %d: %v", offset, err)
		}
	}
	seed(1, "gmail.com", "sent")
	seed(2, "gmail.com", "bounced")
	seed(3, "yahoo.com", "sent")

	if got, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{RecipientDomain: "gmail.com"}); err != nil || len(got) != 2 {
		t.Errorf("recipient_domain=gmail.com → %d err %v, want 2", len(got), err)
	}
	if got, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{DeliveryStatus: "bounced"}); err != nil || len(got) != 1 {
		t.Errorf("delivery_status=bounced → %d err %v, want 1", len(got), err)
	}
	if got, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{RecipientDomain: "gmail.com", DeliveryStatus: "sent"}); err != nil || len(got) != 1 {
		t.Errorf("gmail.com + sent → %d err %v, want 1", len(got), err)
	}
}

func TestListRelayEventsFilterByTimeRange(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	base := time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC)
	for i, offset := range []time.Duration{-2 * time.Hour, -1 * time.Hour, 0, time.Hour} {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       int64(i + 1),
			KafkaOffset:    int64(i + 1),
			IngestedAt:     base.Add(offset),
			EventTimestamp: base.Add(offset),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      "did:plc:x",
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	// Window [base-90min, base+30min) should include two events: -60min and 0.
	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{
		Since: base.Add(-90 * time.Minute),
		Until: base.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 2 {
		t.Errorf("want 2 events in window, got %d", len(events))
	}
}

func TestLastKafkaOffsetEmpty(t *testing.T) {
	s := testStore(t)
	offset, err := s.LastKafkaOffset(context.Background())
	if err != nil {
		t.Fatalf("LastKafkaOffset: %v", err)
	}
	if offset != -1 {
		t.Errorf("want -1 for empty table, got %d", offset)
	}
}

func TestLastKafkaOffsetAfterInserts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for _, off := range []int64{5, 10, 3, 7} {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       off,
			KafkaOffset:    off,
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      "did:plc:x",
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("insert offset=%d: %v", off, err)
		}
	}
	got, err := s.LastKafkaOffset(ctx)
	if err != nil {
		t.Fatalf("LastKafkaOffset: %v", err)
	}
	if got != 10 {
		t.Errorf("LastKafkaOffset = %d, want 10", got)
	}
}

func TestCountEventsByAction(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	base := time.Now().UTC()
	seed := func(offset int64, name string, when time.Time) {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       offset,
			KafkaOffset:    offset,
			IngestedAt:     when,
			EventTimestamp: when,
			ActionName:     name,
			EventType:      name,
			SenderDID:      "did:plc:x",
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	seed(1, "relay_attempt", base.Add(-5*time.Minute))
	seed(2, "relay_attempt", base.Add(-10*time.Minute))
	seed(3, "delivery_result", base.Add(-1*time.Minute))
	seed(4, "relay_attempt", base.Add(-25*time.Hour)) // outside window

	counts, err := s.CountEventsByAction(ctx, base.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CountEventsByAction: %v", err)
	}
	if counts["relay_attempt"] != 2 {
		t.Errorf("relay_attempt count = %d, want 2", counts["relay_attempt"])
	}
	if counts["delivery_result"] != 1 {
		t.Errorf("delivery_result count = %d, want 1", counts["delivery_result"])
	}
}

func TestCountLabelsAppliedExtractsMiddleField(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for i, labels := range [][]string{
		{"SenderDID/trusted_sender/1"},
		{"SenderDID/trusted_sender/1", "SenderDID/bulk_sender/1"},
		{"SenderDID/warming_period/1"},
		{"malformed-no-slashes"}, // skipped
	} {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       int64(i + 1),
			KafkaOffset:    int64(i + 1),
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      "did:plc:x",
			LabelsApplied:  labels,
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	counts, err := s.CountLabelsApplied(ctx, time.Now().UTC().Add(-time.Hour))
	if err != nil {
		t.Fatalf("CountLabelsApplied: %v", err)
	}
	if counts["trusted_sender"] != 2 {
		t.Errorf("trusted_sender = %d, want 2", counts["trusted_sender"])
	}
	if counts["bulk_sender"] != 1 {
		t.Errorf("bulk_sender = %d, want 1", counts["bulk_sender"])
	}
	if counts["warming_period"] != 1 {
		t.Errorf("warming_period = %d, want 1", counts["warming_period"])
	}
}

func TestEventsForSenderLimits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for i := int64(1); i <= 5; i++ {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       i,
			KafkaOffset:    i,
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC().Add(time.Duration(i) * time.Second),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      "did:plc:x",
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	events, err := s.EventsForSender(ctx, "did:plc:x", 3)
	if err != nil {
		t.Fatalf("EventsForSender: %v", err)
	}
	if len(events) != 3 {
		t.Errorf("want 3 events with limit=3, got %d", len(events))
	}
}

func TestRelayEventResumeSemantics(t *testing.T) {
	// Simulates a consumer restart: insert a few events, remember the
	// offset, then re-process the same batch + some new ones. Only the
	// new ones should land.
	s := testStore(t)
	ctx := context.Background()

	batch1 := []int64{1, 2, 3}
	for _, off := range batch1 {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID: off, KafkaOffset: off,
			IngestedAt: time.Now().UTC(), EventTimestamp: time.Now().UTC(),
			ActionName: "relay_attempt", EventType: "relay_attempt",
			SenderDID: "did:plc:x", Raw: `{}`,
		}); err != nil {
			t.Fatalf("batch1 insert: %v", err)
		}
	}

	resumeFrom, err := s.LastKafkaOffset(ctx)
	if err != nil || resumeFrom != 3 {
		t.Fatalf("LastKafkaOffset = %d err=%v, want 3", resumeFrom, err)
	}

	// Consumer was told to seek to resumeFrom+1 == 4. Simulate re-delivery
	// of 2, 3 (inside a rebalance) plus 4, 5 (new).
	for _, off := range []int64{2, 3, 4, 5} {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID: off, KafkaOffset: off,
			IngestedAt: time.Now().UTC(), EventTimestamp: time.Now().UTC(),
			ActionName: "relay_attempt", EventType: "relay_attempt",
			SenderDID: "did:plc:x", Raw: `{}`,
		}); err != nil {
			t.Fatalf("resume insert off=%d: %v", off, err)
		}
	}

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{Limit: 500})
	if err != nil {
		t.Fatalf("ListRelayEvents: %v", err)
	}
	if len(events) != 5 {
		t.Errorf("want 5 rows after dedup, got %d", len(events))
	}
}

func TestListRelayEventsFilterShadowOnly(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	seed := func(offset int64, did string, labels []string) {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       offset,
			KafkaOffset:    offset,
			IngestedAt:     time.Now().UTC(),
			EventTimestamp: time.Now().UTC(),
			ActionName:     "relay_attempt",
			EventType:      "relay_attempt",
			SenderDID:      did,
			LabelsApplied:  labels,
			Raw:            `{}`,
		}); err != nil {
			t.Fatalf("seed offset=%d: %v", offset, err)
		}
	}

	// Events with various label shapes. Only the two with "shadow:" labels
	// should survive the ShadowOnly filter.
	seed(1, "did:plc:a", []string{"SenderDID/warming_period/add"})
	seed(2, "did:plc:b", []string{"SenderDID/shadow:bulk_extreme/add"})
	seed(3, "did:plc:c", nil)
	seed(4, "did:plc:d", []string{"SenderDID/shadow:highly_trusted/add", "SenderDomain/velocity_high/add"})

	events, err := s.ListRelayEvents(ctx, ListRelayEventsFilter{ShadowOnly: true})
	if err != nil {
		t.Fatalf("ListRelayEvents ShadowOnly: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 shadow events, got %d", len(events))
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.SenderDID] = true
	}
	if !seen["did:plc:b"] || !seen["did:plc:d"] {
		t.Errorf("expected shadow events from did:plc:b and did:plc:d, got %v", seen)
	}
	if seen["did:plc:a"] || seen["did:plc:c"] {
		t.Errorf("non-shadow events leaked into ShadowOnly result: %v", seen)
	}
}

// TestListEventsForSenderPage_KeysetAndSummary pins #1316: the operator
// per-sender view keyset-walks the full history (fail-closed on DID, no
// dup/skip), and the summary counts are computed across ALL events, not a page.
func TestListEventsForSenderPage_KeysetAndSummary(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sender1"
	base := time.Now().UTC().Truncate(time.Second)

	seed := func(off int64, action, status string, at time.Time) {
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID: off, KafkaOffset: off, IngestedAt: at, EventTimestamp: at,
			ActionName: action, EventType: action, SenderDID: did, DeliveryStatus: status, Raw: `{}`,
		}); err != nil {
			t.Fatalf("seed %d: %v", off, err)
		}
	}
	seed(1, "relay_attempt", "sent", base.Add(-5*time.Minute))
	seed(2, "delivery_result", "bounced", base.Add(-4*time.Minute))
	seed(3, "relay_rejected", "", base.Add(-3*time.Minute))
	seed(4, "relay_attempt", "sent", base.Add(-2*time.Minute))
	seed(5, "delivery_result", "delivered", base.Add(-1*time.Minute))
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 99, KafkaOffset: 99, IngestedAt: base, EventTimestamp: base,
		ActionName: "relay_attempt", EventType: "relay_attempt", SenderDID: "did:plc:other", Raw: `{}`,
	}); err != nil {
		t.Fatal(err)
	}

	// Summary across ALL of the sender's events (the bug fix).
	counts, err := s.CountEventsByActionForSender(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if counts["relay_attempt"] != 2 || counts["delivery_result"] != 2 || counts["relay_rejected"] != 1 {
		t.Errorf("action counts = %v, want relay_attempt:2 delivery_result:2 relay_rejected:1", counts)
	}
	if fails, _ := s.CountSenderFailures(ctx, did); fails != 2 {
		t.Errorf("failures = %d, want 2 (1 bounced + 1 relay_rejected)", fails)
	}

	// Keyset walk, page size 2, newest first — no dup/skip, never the other sender.
	p1, _ := s.ListEventsForSenderPage(ctx, did, false, time.Time{}, 0, 2)
	if len(p1) != 2 || p1[0].ActionID != 5 || p1[1].ActionID != 4 {
		t.Fatalf("page1 actionIDs = %v, want [5 4]", []int64{first(p1), second(p1)})
	}
	last := p1[len(p1)-1]
	p2, _ := s.ListEventsForSenderPage(ctx, did, true, last.EventTimestamp, last.ID, 2)
	if len(p2) != 2 || p2[0].ActionID != 3 || p2[1].ActionID != 2 {
		t.Fatalf("page2 actionIDs = %v, want [3 2]", []int64{first(p2), second(p2)})
	}
	last = p2[len(p2)-1]
	p3, _ := s.ListEventsForSenderPage(ctx, did, true, last.EventTimestamp, last.ID, 2)
	if len(p3) != 1 || p3[0].ActionID != 1 {
		t.Fatalf("page3 = %v, want [1]", []int64{first(p3)})
	}
	for _, pg := range [][]RelayEvent{p1, p2, p3} {
		for _, e := range pg {
			if e.SenderDID != did {
				t.Errorf("leaked event from %s", e.SenderDID)
			}
		}
	}
	// Fail-closed: empty DID returns nil.
	if got, _ := s.ListEventsForSenderPage(ctx, "", false, time.Time{}, 0, 10); got != nil {
		t.Error("empty did must return nil (fail-closed)")
	}
}

func first(p []RelayEvent) int64 {
	if len(p) > 0 {
		return p[0].ActionID
	}
	return -1
}
func second(p []RelayEvent) int64 {
	if len(p) > 1 {
		return p[1].ActionID
	}
	return -1
}
