// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"fmt"
	"testing"
	"time"
)

func TestRecipientSoftBounceCooldown_ExpiryRecoveryAndIsolation(t *testing.T) {
	s := testStore(t)
	const did, domain = "did:plc:recipientcooldown", "cooldown.example"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC().Truncate(time.Second)
	const recipient = "cooling@example.net"
	lastFailure := now.Add(-time.Hour)
	for i := range 3 {
		_, err := s.InsertFeedbackEvent(t.Context(), &FeedbackEvent{
			MemberDID: did, Recipient: recipient, EventType: "bounce_soft",
			MessageID: fmt.Sprintf("<failure-%d@test>", i), CreatedAt: lastFailure.Add(-time.Duration(i) * 24 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	until, err := s.RecipientSoftBounceCooldown(t.Context(), did, "COOLING@example.net", now)
	if err != nil || !until.Equal(lastFailure.Add(24*time.Hour)) {
		t.Fatalf("cooldown=%v error=%v, want %v", until, err, lastFailure.Add(24*time.Hour))
	}
	for _, query := range []struct {
		did, recipient string
		at             time.Time
	}{
		{did, "healthy@example.net", now},
		{"did:plc:other", recipient, now},
		{did, recipient, lastFailure.Add(24 * time.Hour)},
	} {
		until, err := s.RecipientSoftBounceCooldown(t.Context(), query.did, query.recipient, query.at)
		if err != nil || !until.IsZero() {
			t.Fatalf("unexpected cooldown: %v, %v", until, err)
		}
	}
	if _, err := s.InsertMessage(t.Context(), &Message{
		MemberDID: did, FromAddr: "sender@" + domain, ToAddr: recipient, MessageID: "<recovery@test>",
		Status: MsgSent, SMTPCode: 250, CreatedAt: now.Add(-30 * time.Minute), DeliveredAt: now.Add(-20 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	until, err = s.RecipientSoftBounceCooldown(t.Context(), did, recipient, now)
	if err != nil || !until.IsZero() {
		t.Fatalf("successful delivery did not reset cooldown: %v, %v", until, err)
	}
}

func TestRecipientSoftBounceCooldown_DuplicateAndHardFeedbackDoNotTrigger(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:cooldowndedup"
	insertTestMemberWithDomain(t, s, did, "dedup.example")
	now := time.Now().UTC().Truncate(time.Second)
	for i := range 4 {
		eventType := "bounce_soft"
		messageID := "<same@test>"
		if i == 3 {
			eventType, messageID = "bounce_hard", "<hard@test>"
		}
		if _, err := s.InsertFeedbackEvent(t.Context(), &FeedbackEvent{
			MemberDID: did, Recipient: "recipient@example.net", MessageID: messageID,
			EventType: eventType, CreatedAt: now.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	until, err := s.RecipientSoftBounceCooldown(t.Context(), did, "recipient@example.net", now)
	if err != nil || !until.IsZero() {
		t.Fatalf("duplicate or hard feedback triggered cooldown: %v, %v", until, err)
	}
}

func TestRecipientSoftBounceCooldown_IgnoresReviewedAndTestFailures(t *testing.T) {
	s := testStore(t)
	const did, domain = "did:plc:cooldownreview", "review.example"
	insertTestMemberWithDomain(t, s, did, domain)
	now := time.Now().UTC().Truncate(time.Second)
	var reviewID int64
	for i := range 4 {
		messageID := fmt.Sprintf("<review-%d@test>", i)
		id, err := s.InsertMessage(t.Context(), &Message{
			MemberDID: did, FromAddr: "sender@" + domain, ToAddr: "recipient@example.net",
			MessageID: messageID, Status: MsgBounced, CreatedAt: now.Add(-time.Hour), IsTest: i == 3,
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			reviewID = id
		}
		if _, err := s.InsertFeedbackEvent(t.Context(), &FeedbackEvent{
			MemberDID: did, Recipient: "recipient@example.net", MessageID: messageID,
			EventType: "bounce_soft", CreatedAt: now.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if cleared, err := s.ClearBounce(t.Context(), reviewID, "operator", "reviewed failure"); err != nil || !cleared {
		t.Fatalf("ClearBounce: %t, %v", cleared, err)
	}
	until, err := s.RecipientSoftBounceCooldown(t.Context(), did, "recipient@example.net", now)
	if err != nil || !until.IsZero() {
		t.Fatalf("reviewed/test failures triggered cooldown: %v, %v", until, err)
	}
}
