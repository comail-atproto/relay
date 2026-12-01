// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"strings"
	"testing"
	"time"
)

func newInboundStore(t *testing.T) *Store {
	t.Helper()
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestInboundMessages_MigrationIdempotent(t *testing.T) {
	s := newInboundStore(t)
	if err := s.migrateInboundMessages(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if err := s.migrateInboundMessages(); err != nil {
		t.Fatalf("third migrate: %v", err)
	}
}

func TestInboundMessages_InsertAndGet(t *testing.T) {
	s := newInboundStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	m := &InboundMessage{
		ReceivedAt:     now,
		EnvelopeFrom:   "mailer-daemon@gmail.com",
		EnvelopeTo:     "bounces+abc123@atmos.email",
		LocalPart:      "bounces",
		Domain:         "atmos.email",
		Classification: InboundClassBounceDSN,
		MemberDID:      "did:plc:aaaa",
		Subject:        "Mail delivery failed",
		SizeBytes:      1234,
		RawHeaders:     "To: bounces+abc123@atmos.email\r\nSubject: Mail delivery failed\r\n",
		PayloadSummary: "status 5.1.1",
		Disposition:    InboundDispProcessed,
	}
	id, err := s.InsertInboundMessage(ctx, m)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero row id")
	}

	got, err := s.GetInboundMessage(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("row not found after insert")
	}
	if got.Classification != InboundClassBounceDSN {
		t.Errorf("class = %q, want %q", got.Classification, InboundClassBounceDSN)
	}
	if got.MemberDID != "did:plc:aaaa" {
		t.Errorf("did = %q", got.MemberDID)
	}
	if got.SizeBytes != 1234 {
		t.Errorf("size = %d", got.SizeBytes)
	}
	if got.PayloadSummary != "status 5.1.1" {
		t.Errorf("summary = %q", got.PayloadSummary)
	}
	if !got.ReceivedAt.Equal(now) {
		t.Errorf("received_at = %v, want %v", got.ReceivedAt, now)
	}
}

func TestInboundMessages_GetMissingReturnsNil(t *testing.T) {
	s := newInboundStore(t)
	got, err := s.GetInboundMessage(context.Background(), 9999)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for missing row, got %+v", got)
	}
}

func TestInboundMessages_SubjectTruncatedTo200(t *testing.T) {
	s := newInboundStore(t)
	ctx := context.Background()
	long := strings.Repeat("A", 500)

	id, err := s.InsertInboundMessage(ctx, &InboundMessage{
		ReceivedAt:     time.Now().UTC(),
		EnvelopeFrom:   "x@y",
		EnvelopeTo:     "fbl@atmos.email",
		LocalPart:      "fbl",
		Domain:         "atmos.email",
		Classification: InboundClassFBLARF,
		Subject:        long,
		SizeBytes:      10,
		RawHeaders:     "h",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	got, _ := s.GetInboundMessage(ctx, id)
	if got == nil {
		t.Fatal("missing row")
	}
	if len(got.Subject) != 200 {
		t.Errorf("subject len = %d, want 200 (truncated)", len(got.Subject))
	}
}

func seedInbound(t *testing.T, s *Store, mutate func(*InboundMessage)) int64 {
	t.Helper()
	m := &InboundMessage{
		ReceivedAt:     time.Now().UTC(),
		EnvelopeFrom:   "x@provider.com",
		EnvelopeTo:     "fbl@atmos.email",
		LocalPart:      "fbl",
		Domain:         "atmos.email",
		Classification: InboundClassFBLARF,
		MemberDID:      "did:plc:default",
		SizeBytes:      10,
		RawHeaders:     "h",
	}
	if mutate != nil {
		mutate(m)
	}
	id, err := s.InsertInboundMessage(context.Background(), m)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return id
}

func TestInboundMessages_ListFilterByClassification(t *testing.T) {
	s := newInboundStore(t)
	seedInbound(t, s, func(m *InboundMessage) { m.Classification = InboundClassFBLARF })
	seedInbound(t, s, func(m *InboundMessage) { m.Classification = InboundClassBounceDSN })
	seedInbound(t, s, func(m *InboundMessage) { m.Classification = InboundClassBounceDSN })

	rows, err := s.ListInboundMessages(context.Background(), ListInboundFilter{
		Classification: InboundClassBounceDSN,
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	for _, r := range rows {
		if r.Classification != InboundClassBounceDSN {
			t.Errorf("unexpected class %q in filtered result", r.Classification)
		}
	}
}

func TestInboundMessages_ListFilterByMemberDID(t *testing.T) {
	s := newInboundStore(t)
	seedInbound(t, s, func(m *InboundMessage) { m.MemberDID = "did:plc:alpha" })
	seedInbound(t, s, func(m *InboundMessage) { m.MemberDID = "did:plc:beta" })
	seedInbound(t, s, func(m *InboundMessage) { m.MemberDID = "did:plc:alpha" })

	rows, err := s.ListInboundMessages(context.Background(), ListInboundFilter{
		MemberDID: "did:plc:alpha",
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
}

func TestInboundMessages_ListFilterBySinceUntil(t *testing.T) {
	s := newInboundStore(t)
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base.Add(-time.Hour) })
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base })
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base.Add(time.Hour) })
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base.Add(2 * time.Hour) })

	rows, err := s.ListInboundMessages(context.Background(), ListInboundFilter{
		Since: base,
		Until: base.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	// [base, base+2h) should match base and base+1h but not base-1h or base+2h.
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
}

func TestInboundMessages_ListOrderedNewestFirst(t *testing.T) {
	s := newInboundStore(t)
	base := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base })
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base.Add(time.Hour) })
	seedInbound(t, s, func(m *InboundMessage) { m.ReceivedAt = base.Add(2 * time.Hour) })

	rows, err := s.ListInboundMessages(context.Background(), ListInboundFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if !rows[0].ReceivedAt.After(rows[1].ReceivedAt) {
		t.Errorf("rows not ordered newest-first: [0]=%v [1]=%v", rows[0].ReceivedAt, rows[1].ReceivedAt)
	}
}

func TestInboundMessages_CountByMember(t *testing.T) {
	s := newInboundStore(t)
	seedInbound(t, s, func(m *InboundMessage) {
		m.MemberDID = "did:plc:alpha"
		m.Classification = InboundClassFBLARF
	})
	seedInbound(t, s, func(m *InboundMessage) {
		m.MemberDID = "did:plc:alpha"
		m.Classification = InboundClassFBLARF
	})
	seedInbound(t, s, func(m *InboundMessage) {
		m.MemberDID = "did:plc:alpha"
		m.Classification = InboundClassBounceDSN
	})
	seedInbound(t, s, func(m *InboundMessage) {
		m.MemberDID = "did:plc:beta"
		m.Classification = InboundClassFBLARF
	})

	counts, err := s.CountInboundByMember(context.Background(), "did:plc:alpha", time.Time{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if counts[InboundClassFBLARF] != 2 {
		t.Errorf("fbl count = %d, want 2", counts[InboundClassFBLARF])
	}
	if counts[InboundClassBounceDSN] != 1 {
		t.Errorf("bounce count = %d, want 1", counts[InboundClassBounceDSN])
	}
}

func TestInboundMessages_LimitCapped(t *testing.T) {
	s := newInboundStore(t)
	for i := 0; i < 3; i++ {
		seedInbound(t, s, nil)
	}
	rows, err := s.ListInboundMessages(context.Background(), ListInboundFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 3 {
		t.Errorf("got %d rows, want 3", len(rows))
	}
}
