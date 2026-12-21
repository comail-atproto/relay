// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestQueueChecksMemberAuthorizationBeforeDeliveryRelease(t *testing.T) {
	deliverCalled := false
	var got DeliveryResult
	q := NewQueue(func(result DeliveryResult) { got = result }, QueueConfig{
		MaxRetries: 1,
		DeliverFunc: func(context.Context, *QueueEntry, string) DeliveryResult {
			deliverCalled = true
			return DeliveryResult{Status: "sent"}
		},
		ReleaseAuthorizer: func(_ context.Context, entry *QueueEntry) error {
			if entry.MemberDID != "did:plc:member" || entry.SenderDomain != "example.com" {
				t.Fatalf("authorization identity = (%q, %q)", entry.MemberDID, entry.SenderDomain)
			}
			return &ReleaseAuthorizationError{Temporary: false, Reason: "domain_control_invalid"}
		},
	})

	q.deliver(context.Background(), &QueueEntry{
		ID: 7, MemberDID: "did:plc:member", SenderDomain: "example.com",
		To: NewRecipientFromEmail("person@recipient.example"),
	})

	if deliverCalled {
		t.Fatal("delivery dispatcher was called after authorization rejection")
	}
	if got.Status != DeliveryStatusAuthorizationBlocked || got.EntryID != 7 {
		t.Fatalf("delivery result = %+v, want authorization_blocked for entry 7", got)
	}
}

func TestQueueTemporarilyDefersAuthorizationUncertaintyWithoutDelivery(t *testing.T) {
	deliverCalled := false
	q := NewQueue(nil, QueueConfig{
		MaxRetries:    2,
		RetryBackoffs: []time.Duration{time.Minute},
		DeliverFunc: func(context.Context, *QueueEntry, string) DeliveryResult {
			deliverCalled = true
			return DeliveryResult{Status: "sent"}
		},
		ReleaseAuthorizer: func(context.Context, *QueueEntry) error {
			return &ReleaseAuthorizationError{Temporary: true, Reason: "domain_control_unavailable"}
		},
	})
	entry := &QueueEntry{
		ID: 8, MemberDID: "did:plc:member", SenderDomain: "example.com",
		To: NewRecipientFromEmail("person@recipient.example"),
	}

	q.deliver(context.Background(), entry)

	if deliverCalled {
		t.Fatal("delivery dispatcher was called while authorization was unavailable")
	}
	if entry.Attempts != 1 || q.Depth() != 1 {
		t.Fatalf("deferred entry attempts=%d depth=%d, want attempts=1 depth=1", entry.Attempts, q.Depth())
	}
}

func TestQueueReleaseAuthorizationErrorSupportsErrorsAs(t *testing.T) {
	err := &ReleaseAuthorizationError{Temporary: true, Reason: "policy_unavailable"}
	var target *ReleaseAuthorizationError
	if !errors.As(err, &target) || !target.Temporary {
		t.Fatalf("errors.As(%v) did not preserve temporary classification", err)
	}
}

func TestQueueReauthorizesEveryRetryBeforeOpeningAnotherMXConnection(t *testing.T) {
	controlled := true
	deliverCalls := 0
	var terminal DeliveryResult
	q := NewQueue(func(result DeliveryResult) { terminal = result }, QueueConfig{
		MaxRetries:    2,
		RetryBackoffs: []time.Duration{time.Millisecond},
		ReleaseAuthorizer: func(context.Context, *QueueEntry) error {
			if controlled {
				return nil
			}
			return &ReleaseAuthorizationError{Reason: "domain_control_invalid"}
		},
		DeliverFunc: func(_ context.Context, entry *QueueEntry, _ string) DeliveryResult {
			deliverCalls++
			return DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email, Status: "deferred"}
		},
	})
	entry := &QueueEntry{
		ID: 9, MemberDID: "did:plc:member", SenderDomain: "example.com",
		To: NewRecipientFromEmail("person@recipient.example"),
	}

	q.deliver(context.Background(), entry)
	controlled = false
	q.deliver(context.Background(), entry)

	if deliverCalls != 1 {
		t.Fatalf("MX delivery calls = %d, want 1 before control revocation", deliverCalls)
	}
	if terminal.Status != DeliveryStatusAuthorizationBlocked {
		t.Fatalf("terminal status = %q, want authorization_blocked", terminal.Status)
	}
}

func TestQueueKeepsPausedSenderMailInSpoolUntilResume(t *testing.T) {
	spool := NewSpool(t.TempDir())
	paused := true
	deliverCalls, terminalResults := 0, 0
	cfg := QueueConfig{
		MaxRetries: 1,
		ReleaseAuthorizer: func(context.Context, *QueueEntry) error {
			if paused {
				return ErrSendingPaused
			}
			return nil
		},
		DeliverFunc: func(_ context.Context, entry *QueueEntry, _ string) DeliveryResult {
			deliverCalls++
			return DeliveryResult{EntryID: entry.ID, Status: "sent"}
		},
	}
	newQueue := func() *Queue {
		q := NewQueue(func(DeliveryResult) { terminalResults++ }, cfg)
		q.SetSpool(spool)
		return q
	}
	q := newQueue()
	entry := &QueueEntry{ID: 10, MemberDID: "did:plc:member", SenderDomain: "comail.at",
		To: NewRecipientFromEmail("person@recipient.example")}
	if err := q.Enqueue(entry); err != nil {
		t.Fatal(err)
	}

	q.processReady(t.Context())
	if deliverCalls != 0 || terminalResults != 0 || q.Depth() != 1 || entry.Attempts != 0 {
		t.Fatalf("paused delivery moved mail: calls=%d terminal=%d depth=%d attempts=%d", deliverCalls, terminalResults, q.Depth(), entry.Attempts)
	}

	restarted := newQueue()
	if loaded, err := restarted.LoadSpool(); err != nil || loaded != 1 {
		t.Fatalf("paused mail was not recoverable after restart: loaded=%d err=%v", loaded, err)
	}
	paused = false
	restarted.processReady(t.Context())
	if deliverCalls != 1 || terminalResults != 1 || restarted.Depth() != 0 {
		t.Fatalf("resumed delivery: calls=%d terminal=%d depth=%d", deliverCalls, terminalResults, restarted.Depth())
	}
}
