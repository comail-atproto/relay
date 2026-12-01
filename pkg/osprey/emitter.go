// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl"
)

const defaultTopic = "osprey.actions_input"

// messageWriter is satisfied by *kafka.Writer and by test doubles.
type messageWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// EmitterMetrics is an optional interface for Prometheus counters.
// Nil-safe — the emitter works without metrics.
type EmitterMetrics interface {
	IncEmitted(eventType string)
	IncFailed(eventType string)
	// IncSpooled fires when an event lands on disk because the
	// broker rejected/silently dropped it (DLQ).
	IncSpooled(eventType string)
	// IncReplayed fires when a previously-spooled event finally
	// makes it to the broker on a subsequent retry.
	IncReplayed(eventType string)
	// IncDropped fires when the spool overflows and an event is
	// permanently lost. reason names the trigger ("overflow",
	// "corrupt").
	IncDropped(reason string)
	// SetSpoolDepth republishes the current spool size as a gauge.
	SetSpoolDepth(n int)
}

// Emitter sends relay events to Osprey via Kafka.
// Use NewEmitter for a real Kafka connection, or Noop() for a disabled emitter.
type Emitter struct {
	writer    messageWriter
	transport *kafka.Transport
	counter   atomic.Int64
	enabled   bool
	metrics   EmitterMetrics
	// spool persists events that didn't reach the broker on first
	// attempt. The replayer drains it back when Kafka is healthy
	// again. nil = no spool wired (legacy fire-and-forget).
	spool *EventSpool
}

// NewEmitter creates an emitter that writes to the given Kafka broker.
// The topic defaults to "osprey.actions_input".
func NewEmitter(broker string, mechanisms ...sasl.Mechanism) *Emitter {
	e := &Emitter{enabled: true}

	w := &kafka.Writer{
		Addr:         kafka.TCP(broker),
		Topic:        defaultTopic,
		Balancer:     &kafka.LeastBytes{},
		BatchTimeout: 10 * time.Millisecond, // low latency for prototype
		Async:        true,                  // fire-and-forget, don't block relay
		// Completion is called for every batch — this is the ONLY place
		// async write outcomes are observable. WriteMessages returns nil
		// immediately for all queue-accepted writes, so emit/fail metric
		// attribution MUST happen here rather than at the Emit call site.
		Completion: e.handleCompletion,
	}
	if len(mechanisms) > 0 && mechanisms[0] != nil {
		e.transport = &kafka.Transport{SASL: mechanisms[0], Dial: (&net.Dialer{Timeout: 3 * time.Second, DualStack: true}).DialContext}
		w.Transport = e.transport
	}
	e.writer = w
	return e
}

// handleCompletion is the Kafka async write completion callback. It is the
// authoritative source for "did this batch reach the broker" — sync write
// errors from WriteMessages are a separate, rare path (buffer-full /
// client-shutdown) handled inside Emit.
//
// Per-event-type attribution relies on the "event_type" header that Emit
// attaches to every produced message.
//
// On batch failure with a spool wired, every message in the batch is
// re-spooled so a downstream replayer can retry. Without the spool, the
// failure is logged + counted only — legacy behavior.
func (e *Emitter) handleCompletion(messages []kafka.Message, err error) {
	if err != nil {
		log.Printf("osprey.kafka_batch_error: messages=%d error=%v", len(messages), err)
	}
	for _, m := range messages {
		et := eventTypeFromHeaders(m.Headers)
		if err != nil {
			if e.metrics != nil {
				e.metrics.IncFailed(et)
			}
			e.spoolEvent(et, string(m.Key), m.Value)
		} else if e.metrics != nil {
			e.metrics.IncEmitted(et)
		}
	}
}

// eventTypeFromHeaders extracts the event_type header set by Emit. Returns
// "unknown" if absent (e.g. an in-flight message from a previous emitter
// build during a rolling deploy) so operators still see it in the metric.
func eventTypeFromHeaders(hs []kafka.Header) string {
	for _, h := range hs {
		if h.Key == "event_type" {
			return string(h.Value)
		}
	}
	return "unknown"
}

// newEmitterWithWriter creates an emitter using the provided writer. Used in tests.
func newEmitterWithWriter(w messageWriter) *Emitter {
	return &Emitter{writer: w, enabled: true}
}

// Noop returns an emitter that discards all events.
func Noop() *Emitter {
	return &Emitter{enabled: false}
}

// SetMetrics attaches optional Prometheus metrics to the emitter.
func (e *Emitter) SetMetrics(m EmitterMetrics) {
	e.metrics = m
}

// SetSpool wires an on-disk dead-letter queue. When set, events that
// fail to write or that the broker rejects asynchronously are landed
// to the spool instead of being silently dropped. Call ReplaySpool
// periodically (cmd/relay drives this from a GoSafe goroutine) to
// drain the queue back to the broker after recovery.
func (e *Emitter) SetSpool(s *EventSpool) {
	e.spool = s
	if s != nil && e.metrics != nil {
		s.SetDropper(spoolDropperBridge{e.metrics})
	}
}

// spoolDropperBridge adapts EmitterMetrics.IncDropped to the
// SpoolDropper interface so the spool itself doesn't need to import
// the emitter's metrics shape.
type spoolDropperBridge struct{ m EmitterMetrics }

func (s spoolDropperBridge) IncDropped(reason string) { s.m.IncDropped(reason) }

// spoolEvent persists a (key, payload) pair for later replay,
// recording the spool/drop metrics as appropriate. Caller MUST have
// already failed a real send attempt; spoolEvent is a recovery path,
// not a primary write.
func (e *Emitter) spoolEvent(eventType, key string, payload []byte) {
	if e.spool == nil {
		return
	}
	if err := e.spool.Write(eventType, key, payload); err != nil {
		log.Printf("osprey.spool.write_error: event_type=%s error=%v", eventType, err)
		if e.metrics != nil {
			e.metrics.IncDropped("spool_write_error")
		}
		return
	}
	if e.metrics != nil {
		e.metrics.IncSpooled(eventType)
	}
}

// ReplaySpool drains spooled events back to the broker. Call from a
// periodic loop in cmd/relay. Returns (replayed, failed) counts so
// the caller can log a single summary line per pass. Errors from the
// underlying directory listing surface as the third return.
//
// Per-event replay uses the same writer.WriteMessages path as live
// Emit; failures land back on the spool (the entry was never deleted)
// for the next pass. So a sustained Kafka outage manifests as a
// growing spool depth (visible via the gauge) without permanent
// loss until the cap is hit.
func (e *Emitter) ReplaySpool(ctx context.Context) (int, int, error) {
	if e.spool == nil || !e.enabled {
		return 0, 0, nil
	}
	replayed, failed, err := e.spool.Walk(func(se SpooledEvent) error {
		writeErr := e.writer.WriteMessages(ctx, kafka.Message{
			Key:   []byte(se.Key),
			Value: se.Payload,
			Headers: []kafka.Header{
				{Key: "event_type", Value: []byte(se.EventType)},
			},
		})
		if writeErr != nil {
			return writeErr
		}
		if e.metrics != nil {
			e.metrics.IncReplayed(se.EventType)
		}
		return nil
	})
	if e.metrics != nil {
		e.metrics.SetSpoolDepth(e.spool.Depth())
	}
	return replayed, failed, err
}

// Emit sends an event to Osprey. It is non-blocking (async writes)
// and never returns an error to avoid impacting relay operations.
func (e *Emitter) Emit(ctx context.Context, data EventData) {
	if !e.enabled {
		return
	}

	id := e.counter.Add(1)
	evt := Event{
		SendTime: time.Now().UTC(),
		Data: ActionData{
			ActionID:   fmt.Sprintf("%d", id),
			ActionName: data.EventType,
			Data:       data,
		},
	}

	payload, err := json.Marshal(evt)
	if err != nil {
		log.Printf("osprey.marshal_error: event_type=%s error=%v", data.EventType, err)
		if e.metrics != nil {
			e.metrics.IncFailed(data.EventType)
		}
		return
	}

	// The event_type header lets handleCompletion attribute emit/fail metrics
	// per event type without re-parsing the JSON body after the async flush.
	if err := e.writer.WriteMessages(ctx, kafka.Message{
		Key:   []byte(data.SenderDID),
		Value: payload,
		Headers: []kafka.Header{
			{Key: "event_type", Value: []byte(data.EventType)},
		},
	}); err != nil {
		// With Async=true this covers buffer-full and client-shutdown only —
		// the common "broker unreachable" case surfaces through Completion.
		log.Printf("osprey.write_error: event_type=%s error=%v", data.EventType, err)
		if e.metrics != nil {
			e.metrics.IncFailed(data.EventType)
		}
		// Sync-error spool: same failure mode as the async batch
		// case in handleCompletion. Without this branch the buffer-
		// full / shutdown class of failures is silently lost even
		// when the spool is wired.
		e.spoolEvent(data.EventType, data.SenderDID, payload)
	}
	// Happy-path IncEmitted is intentionally NOT here — it fires in
	// handleCompletion once the broker actually confirms the batch. Doing
	// it here would overcount during Kafka outages.
}

// Close flushes pending writes and closes the Kafka connection.
func (e *Emitter) Close() error {
	if !e.enabled || e.writer == nil {
		return nil
	}
	err := e.writer.Close()
	if e.transport != nil {
		e.transport.CloseIdleConnections()
	}
	return err
}

// Enabled returns whether the emitter is active.
func (e *Emitter) Enabled() bool {
	return e.enabled
}
