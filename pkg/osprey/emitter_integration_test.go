// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/segmentio/kafka-go"
)

// mockWriter captures written messages for assertion in tests.
type mockWriter struct {
	mu       sync.Mutex
	messages []kafka.Message
	closeErr error
	writeErr error
	closed   bool
}

func (m *mockWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	m.messages = append(m.messages, msgs...)
	return nil
}

func (m *mockWriter) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return m.closeErr
}

func (m *mockWriter) captured() []kafka.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]kafka.Message, len(m.messages))
	copy(out, m.messages)
	return out
}

// TestEmitterPublishesRelayAttempt verifies that Emit for a relay_attempt
// writes exactly one message with the correct JSON shape.
func TestEmitterPublishesRelayAttempt(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	e.Emit(context.Background(), EventData{
		EventType:      EventRelayAttempt,
		SenderDID:      "did:plc:abc123",
		SenderDomain:   "example.com",
		RecipientCount: 2,
		SendCount:      50,
		MemberAgeDays:  10,
	})

	msgs := w.captured()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}

	var evt Event
	if err := json.Unmarshal(msgs[0].Value, &evt); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, msgs[0].Value)
	}

	if evt.Data.ActionName != EventRelayAttempt {
		t.Errorf("action_name = %q, want %q", evt.Data.ActionName, EventRelayAttempt)
	}
	if evt.Data.Data.SenderDID != "did:plc:abc123" {
		t.Errorf("sender_did = %q, want %q", evt.Data.Data.SenderDID, "did:plc:abc123")
	}
	if evt.Data.Data.SenderDomain != "example.com" {
		t.Errorf("sender_domain = %q, want %q", evt.Data.Data.SenderDomain, "example.com")
	}
	if evt.Data.Data.RecipientCount != 2 {
		t.Errorf("recipient_count = %d, want 2", evt.Data.Data.RecipientCount)
	}
	if evt.Data.Data.SendCount != 50 {
		t.Errorf("send_count = %d, want 50", evt.Data.Data.SendCount)
	}
	if evt.Data.Data.MemberAgeDays != 10 {
		t.Errorf("member_age_days = %d, want 10", evt.Data.Data.MemberAgeDays)
	}
	if evt.SendTime.IsZero() {
		t.Error("send_time should not be zero")
	}
}

// TestEmitterPublishesDeliveryResult verifies delivery_result events carry
// the bounce-specific fields Osprey needs to evaluate bounce reputation rules.
func TestEmitterPublishesDeliveryResult(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	e.Emit(context.Background(), EventData{
		EventType:       EventDeliveryResult,
		SenderDID:       "did:plc:sender",
		SenderDomain:    "mail.example.com",
		RecipientDomain: "gmail.com",
		DeliveryStatus:  "bounced",
		SMTPCode:        550,
		BounceRate:      9.2,
	})

	msgs := w.captured()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}

	var evt Event
	if err := json.Unmarshal(msgs[0].Value, &evt); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	d := evt.Data.Data
	if d.RecipientDomain != "gmail.com" {
		t.Errorf("recipient_domain = %q, want %q", d.RecipientDomain, "gmail.com")
	}
	if d.DeliveryStatus != "bounced" {
		t.Errorf("delivery_status = %q, want %q", d.DeliveryStatus, "bounced")
	}
	if d.SMTPCode != 550 {
		t.Errorf("smtp_code = %d, want 550", d.SMTPCode)
	}
	if d.BounceRate != 9.2 {
		t.Errorf("bounce_rate = %f, want 9.2", d.BounceRate)
	}
}

// TestEmitterKeyIsSetToSenderDID verifies the Kafka message key matches the
// sender DID so Osprey's Kafka partitioning groups events by entity.
func TestEmitterKeyIsSetToSenderDID(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	did := "did:plc:unique123"
	e.Emit(context.Background(), EventData{
		EventType: EventRelayAttempt,
		SenderDID: did,
	})

	msgs := w.captured()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if string(msgs[0].Key) != did {
		t.Errorf("message key = %q, want %q", msgs[0].Key, did)
	}
}

// TestEmitterCounterIncrements verifies action_id is unique and monotonically
// increasing across calls — Osprey uses this to deduplicate events.
func TestEmitterCounterIncrements(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	for i := 0; i < 3; i++ {
		e.Emit(context.Background(), EventData{
			EventType: EventRelayAttempt,
			SenderDID: "did:plc:test",
		})
	}

	msgs := w.captured()
	if len(msgs) != 3 {
		t.Fatalf("expected 3 messages, got %d", len(msgs))
	}

	ids := make(map[string]bool)
	var prev int64
	for i, msg := range msgs {
		var evt Event
		if err := json.Unmarshal(msg.Value, &evt); err != nil {
			t.Fatalf("msg %d unmarshal: %v", i, err)
		}
		id := evt.Data.ActionID
		if ids[id] {
			t.Errorf("duplicate action_id %q at position %d", id, i)
		}
		ids[id] = true

		var n int64
		if _, err := fmt.Sscanf(id, "%d", &n); err != nil {
			t.Errorf("msg %d: action_id %q is not a number: %v", i, id, err)
		}
		if i > 0 && n <= prev {
			t.Errorf("msg %d: action_id %d not greater than previous %d", i, n, prev)
		}
		prev = n
	}
}

// TestEmitterWriteErrorIsSwallowed verifies that Kafka write failures are
// logged but never returned to the caller — they must not block the relay.
func TestEmitterWriteErrorIsSwallowed(t *testing.T) {
	w := &mockWriter{writeErr: errors.New("broker unavailable")}
	e := newEmitterWithWriter(w)

	// Must not panic or return an error.
	e.Emit(context.Background(), EventData{
		EventType: EventRelayAttempt,
		SenderDID: "did:plc:test",
	})
	// No assertion needed — reaching here means the error was swallowed.
}

// TestEmitterCloseDelegates verifies Close() is forwarded to the underlying writer.
func TestEmitterCloseDelegates(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)
	if err := e.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if !w.closed {
		t.Error("expected underlying writer Close() to be called")
	}
}

// TestEmitterCloseError propagates underlying close errors to the caller.
func TestEmitterCloseError(t *testing.T) {
	closeErr := errors.New("flush failed")
	w := &mockWriter{closeErr: closeErr}
	e := newEmitterWithWriter(w)
	if err := e.Close(); !errors.Is(err, closeErr) {
		t.Errorf("Close() = %v, want %v", err, closeErr)
	}
}

// TestEmitterContextPropagatedOnCancel verifies that a cancelled context
// causes the write to fail and the error to be swallowed (not panicked).
func TestEmitterContextPropagatedOnCancel(t *testing.T) {
	// Use a writer that checks whether the context is done.
	w := &contextCheckingWriter{}
	e := newEmitterWithWriter(w)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancel

	e.Emit(ctx, EventData{
		EventType: EventRelayAttempt,
		SenderDID: "did:plc:test",
	})

	if !w.sawCancelledCtx {
		t.Error("expected writer to receive cancelled context")
	}
}

// contextCheckingWriter records whether WriteMessages was called with a
// cancelled context.
type contextCheckingWriter struct {
	sawCancelledCtx bool
}

func (c *contextCheckingWriter) WriteMessages(ctx context.Context, _ ...kafka.Message) error {
	if ctx.Err() != nil {
		c.sawCancelledCtx = true
	}
	return ctx.Err()
}
func (c *contextCheckingWriter) Close() error { return nil }

// --- Async write observability ---
//
// kafka-go with Async=true returns nil from WriteMessages for every
// queue-accepted write, so the actual broker success/failure can only be
// observed from the Completion callback. These tests pin that contract.

// fakeMetrics records EmitterMetrics calls for assertion.
type fakeMetrics struct {
	mu         sync.Mutex
	emitted    map[string]int
	failed     map[string]int
	spooled    map[string]int
	replayed   map[string]int
	dropped    map[string]int
	spoolDepth int
}

func (f *fakeMetrics) IncEmitted(t string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.emitted == nil {
		f.emitted = map[string]int{}
	}
	f.emitted[t]++
}

func (f *fakeMetrics) IncFailed(t string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == nil {
		f.failed = map[string]int{}
	}
	f.failed[t]++
}

func (f *fakeMetrics) IncSpooled(t string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.spooled == nil {
		f.spooled = map[string]int{}
	}
	f.spooled[t]++
}

func (f *fakeMetrics) IncReplayed(t string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.replayed == nil {
		f.replayed = map[string]int{}
	}
	f.replayed[t]++
}

func (f *fakeMetrics) IncDropped(reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dropped == nil {
		f.dropped = map[string]int{}
	}
	f.dropped[reason]++
}

func (f *fakeMetrics) SetSpoolDepth(n int) {
	f.mu.Lock()
	f.spoolDepth = n
	f.mu.Unlock()
}

// TestEmitAttachesEventTypeHeader: the Completion callback runs long after
// Emit returns and receives only kafka.Messages, so the event type must be
// carried on the message itself (header) rather than captured by closure.
// Without this header the per-event-type metric attribution doesn't work.
func TestEmitAttachesEventTypeHeader(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	e.Emit(context.Background(), EventData{
		EventType: EventRelayAttempt,
		SenderDID: "did:plc:test",
	})

	msgs := w.captured()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	var got string
	for _, h := range msgs[0].Headers {
		if h.Key == "event_type" {
			got = string(h.Value)
		}
	}
	if got != EventRelayAttempt {
		t.Errorf("event_type header = %q, want %q", got, EventRelayAttempt)
	}
}

func TestCompletionCallbackIncrementsEmittedOnSuccess(t *testing.T) {
	m := &fakeMetrics{}
	e := &Emitter{enabled: true, metrics: m}
	e.handleCompletion([]kafka.Message{
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventRelayAttempt)}}},
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventDeliveryResult)}}},
	}, nil)

	if m.emitted[EventRelayAttempt] != 1 {
		t.Errorf("emitted[%s] = %d, want 1", EventRelayAttempt, m.emitted[EventRelayAttempt])
	}
	if m.emitted[EventDeliveryResult] != 1 {
		t.Errorf("emitted[%s] = %d, want 1", EventDeliveryResult, m.emitted[EventDeliveryResult])
	}
	if len(m.failed) != 0 {
		t.Errorf("no failures expected on success completion, got %v", m.failed)
	}
}

func TestCompletionCallbackIncrementsFailedOnError(t *testing.T) {
	m := &fakeMetrics{}
	e := &Emitter{enabled: true, metrics: m}
	e.handleCompletion([]kafka.Message{
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventRelayAttempt)}}},
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventBounceReceived)}}},
	}, errors.New("broker unreachable"))

	if m.failed[EventRelayAttempt] != 1 {
		t.Errorf("failed[%s] = %d, want 1", EventRelayAttempt, m.failed[EventRelayAttempt])
	}
	if m.failed[EventBounceReceived] != 1 {
		t.Errorf("failed[%s] = %d, want 1", EventBounceReceived, m.failed[EventBounceReceived])
	}
	if len(m.emitted) != 0 {
		t.Errorf("no emits expected on failed completion, got %v", m.emitted)
	}
}

func TestCompletionCallbackNilMetricsSafe(t *testing.T) {
	// The completion callback runs regardless of whether metrics are wired up.
	// A nil metrics field must not panic — tests that run without SetMetrics
	// (and production configurations that run without Prometheus) depend on this.
	e := &Emitter{enabled: true}
	e.handleCompletion([]kafka.Message{
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventRelayAttempt)}}},
	}, nil)
	e.handleCompletion([]kafka.Message{
		{Headers: []kafka.Header{{Key: "event_type", Value: []byte(EventRelayAttempt)}}},
	}, errors.New("broker"))
}

func TestCompletionCallbackUnknownEventTypeUsesFallback(t *testing.T) {
	// Defensive: a message with no event_type header (e.g. from an older
	// emitter build during a rolling deploy) must still be counted rather
	// than silently dropped — we surface it under "unknown" so operators
	// can spot it.
	m := &fakeMetrics{}
	e := &Emitter{enabled: true, metrics: m}
	e.handleCompletion([]kafka.Message{{}}, nil) // no headers

	if m.emitted["unknown"] != 1 {
		t.Errorf("unknown event_type must still be counted, got emitted=%v", m.emitted)
	}
}

// TestEmitterMessageBodyIsValidJSON verifies the published payload can be
// parsed back into the Event type by any consumer (including Osprey).
func TestEmitterMessageBodyIsValidJSON(t *testing.T) {
	w := &mockWriter{}
	e := newEmitterWithWriter(w)

	e.Emit(context.Background(), EventData{
		EventType:    EventRelayRejected,
		SenderDID:    "did:plc:spammer",
		SenderDomain: "spam.example.com",
		RejectReason: "rate_limit: hourly limit exceeded",
	})

	msgs := w.captured()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}

	if !json.Valid(msgs[0].Value) {
		t.Errorf("message value is not valid JSON: %s", msgs[0].Value)
	}

	// Osprey expects send_time at the top level.
	if !strings.Contains(string(msgs[0].Value), `"send_time"`) {
		t.Error(`message must contain "send_time" field`)
	}
	// Osprey expects action_name to match the event type.
	if !strings.Contains(string(msgs[0].Value), `"relay_rejected"`) {
		t.Error(`message must contain the event type as action_name`)
	}
}
