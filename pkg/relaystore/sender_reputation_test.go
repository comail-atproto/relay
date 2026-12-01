// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestSenderReputation_EmptyStore(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	rep, err := s.SenderReputation(ctx, "did:plc:nobody", time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("SenderReputation on empty store: %v", err)
	}
	if rep.Total != 0 || rep.Bounces != 0 || rep.Complaints != 0 {
		t.Errorf("counts = (%d,%d,%d), want all zero", rep.Total, rep.Bounces, rep.Complaints)
	}
	if rep.SuspendedNow {
		t.Errorf("SuspendedNow = true, want false for unknown DID")
	}
	if rep.DID != "did:plc:nobody" {
		t.Errorf("DID echo = %q", rep.DID)
	}
}

func TestSenderReputation_CountsRelayEventsByActionAndWindow(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sender1"
	other := "did:plc:other"

	now := time.Now().UTC()
	since := now.Add(-30 * 24 * time.Hour)
	insideWindow := now.Add(-1 * time.Hour)
	outsideWindow := now.Add(-31 * 24 * time.Hour)

	// In-window events for our DID: 5 deliveries + 2 rejected + 1 hard
	// bounce. The hard classification is preserved in Osprey's raw event.
	for i, action := range []string{
		"delivery_result", "delivery_result", "delivery_result",
		"delivery_result", "delivery_result",
		"relay_rejected", "relay_rejected",
		"bounce_received",
	} {
		raw := ""
		if action == "bounce_received" {
			raw = `{"BounceType":"hard"}`
		}
		if err := s.InsertRelayEvent(ctx, &RelayEvent{
			ActionID:       int64(i + 1),
			KafkaOffset:    int64(i + 1),
			IngestedAt:     now,
			EventTimestamp: insideWindow,
			ActionName:     action,
			SenderDID:      did,
			Raw:            raw,
		}); err != nil {
			t.Fatalf("InsertRelayEvent %d: %v", i, err)
		}
	}

	// A soft DSN remains visible in relay_events but must not feed the
	// clean-sender labeler's hard-bounce reputation.
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 99, KafkaOffset: 99, IngestedAt: now,
		EventTimestamp: insideWindow, ActionName: "bounce_received",
		SenderDID: did, Raw: `{"bounce_type":"soft"}`,
	}); err != nil {
		t.Fatalf("InsertRelayEvent soft bounce: %v", err)
	}

	// In-window event for a different DID — must not be counted
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 100, KafkaOffset: 100, IngestedAt: now,
		EventTimestamp: insideWindow, ActionName: "delivery_result", SenderDID: other,
	}); err != nil {
		t.Fatalf("InsertRelayEvent other: %v", err)
	}

	// Out-of-window event for our DID — must not be counted
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 200, KafkaOffset: 200, IngestedAt: now,
		EventTimestamp: outsideWindow, ActionName: "delivery_result", SenderDID: did,
	}); err != nil {
		t.Fatalf("InsertRelayEvent stale: %v", err)
	}

	// Action types we explicitly do not count toward Total — relay_attempt,
	// member_suspended. Both should be ignored.
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 300, KafkaOffset: 300, IngestedAt: now,
		EventTimestamp: insideWindow, ActionName: "relay_attempt", SenderDID: did,
	}); err != nil {
		t.Fatalf("InsertRelayEvent attempt: %v", err)
	}
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionID: 301, KafkaOffset: 301, IngestedAt: now,
		EventTimestamp: insideWindow, ActionName: "member_suspended", SenderDID: did,
	}); err != nil {
		t.Fatalf("InsertRelayEvent suspended: %v", err)
	}

	rep, err := s.SenderReputation(ctx, did, since)
	if err != nil {
		t.Fatalf("SenderReputation: %v", err)
	}
	if rep.Total != 7 {
		t.Errorf("Total = %d, want 7 (5 delivery + 2 rejected)", rep.Total)
	}
	if rep.Bounces != 1 {
		t.Errorf("Bounces = %d, want 1 hard bounce (soft excluded)", rep.Bounces)
	}
}

func TestSenderReputation_CountsComplaintsFromInbound(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:complainer"
	other := "did:plc:innocent"

	now := time.Now().UTC()
	since := now.Add(-30 * 24 * time.Hour)
	inside := now.Add(-1 * time.Hour)
	outside := now.Add(-31 * 24 * time.Hour)

	// 3 complaints in window for our DID
	for i := 0; i < 3; i++ {
		if _, err := s.InsertInboundMessage(ctx, &InboundMessage{
			ReceivedAt:     inside,
			EnvelopeFrom:   "fbl@gmail.com",
			EnvelopeTo:     "fbl-incoming@atmos.email",
			LocalPart:      "fbl-incoming",
			Domain:         "atmos.email",
			Classification: InboundClassFBLARF,
			MemberDID:      did,
			Disposition:    InboundDispProcessed,
			SizeBytes:      512,
		}); err != nil {
			t.Fatalf("InsertInboundMessage complaint %d: %v", i, err)
		}
	}
	for _, disposition := range []string{"unattributed", "duplicate"} {
		if _, err := s.InsertInboundMessage(ctx, &InboundMessage{
			ReceivedAt: inside, EnvelopeFrom: "fbl@gmail.com", EnvelopeTo: "fbl-incoming@atmos.email",
			LocalPart: "fbl-incoming", Domain: "atmos.email", Classification: InboundClassFBLARF,
			MemberDID: did, Disposition: disposition, SizeBytes: 512,
		}); err != nil {
			t.Fatalf("InsertInboundMessage %s: %v", disposition, err)
		}
	}

	// One complaint OUT of window — must be excluded
	if _, err := s.InsertInboundMessage(ctx, &InboundMessage{
		ReceivedAt:     outside,
		EnvelopeFrom:   "fbl@gmail.com",
		EnvelopeTo:     "fbl-incoming@atmos.email",
		LocalPart:      "fbl-incoming",
		Domain:         "atmos.email",
		Classification: InboundClassFBLARF,
		MemberDID:      did,
		Disposition:    InboundDispProcessed,
		SizeBytes:      512,
	}); err != nil {
		t.Fatalf("InsertInboundMessage stale: %v", err)
	}

	// Complaint for a different DID — must be excluded
	if _, err := s.InsertInboundMessage(ctx, &InboundMessage{
		ReceivedAt:     inside,
		EnvelopeFrom:   "fbl@gmail.com",
		EnvelopeTo:     "fbl-incoming@atmos.email",
		LocalPart:      "fbl-incoming",
		Domain:         "atmos.email",
		Classification: InboundClassFBLARF,
		MemberDID:      other,
		Disposition:    InboundDispProcessed,
		SizeBytes:      512,
	}); err != nil {
		t.Fatalf("InsertInboundMessage other: %v", err)
	}

	// In-window inbound that is NOT a complaint (a bounce DSN) — must be excluded
	if _, err := s.InsertInboundMessage(ctx, &InboundMessage{
		ReceivedAt:     inside,
		EnvelopeFrom:   "mailer-daemon@gmail.com",
		EnvelopeTo:     "bounce-incoming@atmos.email",
		LocalPart:      "bounce-incoming",
		Domain:         "atmos.email",
		Classification: InboundClassBounceDSN,
		MemberDID:      did,
		SizeBytes:      512,
	}); err != nil {
		t.Fatalf("InsertInboundMessage bounce: %v", err)
	}

	rep, err := s.SenderReputation(ctx, did, since)
	if err != nil {
		t.Fatalf("SenderReputation: %v", err)
	}
	if rep.Complaints != 3 {
		t.Errorf("Complaints = %d, want 3", rep.Complaints)
	}
}

func TestSenderReputation_DetectsSuspension(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	activeDID := "did:plc:active1234567890"
	suspendedDID := "did:plc:suspended123456"

	insertTestMemberWithDomain(t, s, activeDID, "active.example")
	insertTestMemberWithDomain(t, s, suspendedDID, "suspended.example")

	if err := s.UpdateMemberStatus(ctx, suspendedDID, StatusSuspended, "high bounce"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}

	since := time.Now().Add(-30 * 24 * time.Hour)

	repActive, err := s.SenderReputation(ctx, activeDID, since)
	if err != nil {
		t.Fatalf("SenderReputation active: %v", err)
	}
	if repActive.SuspendedNow {
		t.Errorf("active member SuspendedNow = true, want false")
	}

	repSuspended, err := s.SenderReputation(ctx, suspendedDID, since)
	if err != nil {
		t.Fatalf("SenderReputation suspended: %v", err)
	}
	if !repSuspended.SuspendedNow {
		t.Errorf("suspended member SuspendedNow = false, want true")
	}
}

func TestSenderReputation_TimestampWindowEcho(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	since := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	rep, err := s.SenderReputation(ctx, "did:plc:any", since)
	if err != nil {
		t.Fatalf("SenderReputation: %v", err)
	}
	if !rep.Since.Equal(since) {
		t.Errorf("Since = %v, want %v", rep.Since, since)
	}
	if rep.Until.Before(since) {
		t.Errorf("Until %v before Since %v", rep.Until, since)
	}
}
