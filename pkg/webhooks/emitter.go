// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// MaxPayloadBytes bounds each encoded JSON delivery stored in the queue and
// sent to a receiver. Oversized data is rejected before endpoint fan-out.
const MaxPayloadBytes = 64 * 1024

// Emitter writes one delivery per matching active endpoint. Emit is best effort;
// EmitStrict returns failures for acknowledgement retries, and EmitTx lets the
// caller roll back a state change with its outbox rows.
type Emitter struct {
	store  emitterStore
	logger *log.Logger
	now    func() time.Time
}

type emitterStore interface {
	ListWebhookEndpointsForOutbox(context.Context, string) ([]*relaystore.WebhookEndpoint, error)
	EnqueueWebhookDelivery(context.Context, *relaystore.WebhookDelivery) (string, error)
}

// NewEmitter constructs an emitter bound to the given store.
func NewEmitter(store emitterStore, opts ...Option) *Emitter {
	d := &Dispatcher{logger: log.Default(), now: func() time.Time { return time.Now().UTC() }}
	for _, opt := range opts {
		opt(d)
	}
	return &Emitter{store: store, logger: d.logger, now: d.now}
}

// Payload is the JSON shape every member webhook receives.
type Payload struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	CreatedAt    string         `json:"createdAt"`
	MemberDID    string         `json:"memberDid,omitempty"`
	MemberDomain string         `json:"memberDomain,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
}

// Emit returns the number of newly enqueued deliveries, excluding duplicates.
// Use a stable source-event key; it is namespaced by event type for endpoint
// deduplication. Store failures are logged while other endpoints continue.
func (e *Emitter) Emit(ctx context.Context, memberDID, memberDomain, eventType, idempotencyKey string, data map[string]any) int {
	if e == nil || e.store == nil {
		return 0
	}
	endpoints, err := e.store.ListWebhookEndpointsForOutbox(ctx, memberDID)
	if err != nil {
		e.logger.Printf("webhooks.emit.list_error: did=%s event=%s error=%v", memberDID, eventType, err)
		return 0
	}
	if len(endpoints) == 0 {
		return 0
	}
	enqueued, _ := e.emitToEndpoints(ctx, endpoints, memberDID, memberDomain, eventType, idempotencyKey, data, false,
		func(ctx context.Context, row *relaystore.WebhookDelivery) (string, error) {
			return e.store.EnqueueWebhookDelivery(ctx, row)
		})
	return enqueued
}

// EmitStrict is the durable non-transactional form used when the caller has
// its own acknowledgement boundary (for example a Kafka offset). Every store
// failure is returned so that boundary can remain uncommitted and retry the
// same idempotency key. EnqueueWebhookDelivery's unique key keeps replays from
// producing duplicate deliveries.
func (e *Emitter) EmitStrict(ctx context.Context, memberDID, memberDomain, eventType, idempotencyKey string, data map[string]any) (int, error) {
	if e == nil || e.store == nil {
		return 0, fmt.Errorf("webhook emitter is not configured")
	}
	endpoints, err := e.store.ListWebhookEndpointsForOutbox(ctx, memberDID)
	if err != nil {
		return 0, fmt.Errorf("list webhook endpoints: %w", err)
	}
	return e.emitToEndpoints(ctx, endpoints, memberDID, memberDomain, eventType, idempotencyKey, data, true,
		func(ctx context.Context, row *relaystore.WebhookDelivery) (string, error) {
			return e.store.EnqueueWebhookDelivery(ctx, row)
		})
}

type transactionalEmitterStore interface {
	ListWebhookEndpointsTx(context.Context, *sql.Tx, string) ([]*relaystore.WebhookEndpoint, error)
	EnqueueWebhookDeliveryTx(context.Context, *sql.Tx, *relaystore.WebhookDelivery) (string, error)
}

// EmitTx is the strict transaction-scoped form used by authoritative member
// lifecycle mutations. Any projection error is returned so the caller can
// roll back the state change and its outbox rows together.
func (e *Emitter) EmitTx(ctx context.Context, tx *sql.Tx, memberDID, memberDomain, eventType, idempotencyKey string, data map[string]any) (int, error) {
	if e == nil || e.store == nil {
		return 0, fmt.Errorf("webhook emitter is not configured")
	}
	if tx == nil {
		return 0, fmt.Errorf("webhook transaction is required")
	}
	store, ok := e.store.(transactionalEmitterStore)
	if !ok {
		return 0, fmt.Errorf("webhook store does not support transactional outbox")
	}
	endpoints, err := store.ListWebhookEndpointsTx(ctx, tx, memberDID)
	if err != nil {
		return 0, fmt.Errorf("list webhook endpoints: %w", err)
	}
	return e.emitToEndpoints(ctx, endpoints, memberDID, memberDomain, eventType, idempotencyKey, data, true,
		func(ctx context.Context, row *relaystore.WebhookDelivery) (string, error) {
			return store.EnqueueWebhookDeliveryTx(ctx, tx, row)
		})
}

type deliveryEnqueuer func(context.Context, *relaystore.WebhookDelivery) (string, error)

func (e *Emitter) emitToEndpoints(ctx context.Context, endpoints []*relaystore.WebhookEndpoint, memberDID, memberDomain, eventType, idempotencyKey string, data map[string]any, strict bool, enqueue deliveryEnqueuer) (int, error) {
	if len(endpoints) == 0 {
		return 0, nil
	}
	// Reject oversized data once before fan-out. Each complete encoded
	// delivery is checked again because its envelope also consumes space.
	if data != nil {
		approx, err := json.Marshal(data)
		if err != nil {
			if strict {
				return 0, fmt.Errorf("marshal webhook data: %w", err)
			}
			e.logger.Printf("webhooks.emit.data_marshal_error: did=%s event=%s error=%v", memberDID, eventType, err)
			return 0, nil
		}
		if len(approx) > MaxPayloadBytes {
			if strict {
				return 0, fmt.Errorf("webhook data exceeds %d bytes", MaxPayloadBytes)
			}
			e.logger.Printf("webhooks.emit.oversize_data: did=%s event=%s data_bytes=%d max=%d dropped",
				memberDID, eventType, len(approx), MaxPayloadBytes)
			return 0, nil
		}
	}

	enqueued := 0
	for _, ep := range endpoints {
		if ep.Active != relaystore.WebhookEndpointActive {
			continue
		}
		if !relaystore.FilterMatches(ep.EventFilter, eventType) {
			continue
		}
		// Generate a distinct receiver-visible ID per endpoint.
		deliveryID := relaystore.NewWebhookDeliveryID()
		payload := Payload{
			ID:           deliveryID,
			Type:         eventType,
			CreatedAt:    e.now().Format(time.RFC3339),
			MemberDID:    memberDID,
			MemberDomain: memberDomain,
			Data:         data,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			if strict {
				return enqueued, fmt.Errorf("marshal webhook payload: %w", err)
			}
			e.logger.Printf("webhooks.emit.marshal_error: did=%s event=%s error=%v", memberDID, eventType, err)
			continue
		}
		if len(body) > MaxPayloadBytes {
			if strict {
				return enqueued, fmt.Errorf("webhook payload exceeds %d bytes", MaxPayloadBytes)
			}
			// Skip the oversized delivery; truncating it would break the JSON payload.
			e.logger.Printf("webhooks.emit.oversize_payload: did=%s event=%s endpoint=%d bytes=%d max=%d dropped",
				memberDID, eventType, ep.ID, len(body), MaxPayloadBytes)
			continue
		}
		row := &relaystore.WebhookDelivery{
			ID:             deliveryID,
			EndpointID:     ep.ID,
			MemberDID:      memberDID,
			EventType:      eventType,
			Payload:        body,
			IdempotencyKey: fmt.Sprintf("%s:%s", eventType, idempotencyKey),
			NextAttemptAt:  e.now(),
		}
		existingID, err := enqueue(ctx, row)
		if err != nil {
			if strict {
				return enqueued, fmt.Errorf("enqueue webhook delivery for endpoint %d: %w", ep.ID, err)
			}
			e.logger.Printf("webhooks.emit.enqueue_error: did=%s endpoint=%d event=%s error=%v",
				memberDID, ep.ID, eventType, err)
			continue
		}
		if existingID == deliveryID {
			enqueued++
		}
	}
	if enqueued > 0 {
		e.logger.Printf("webhooks.emit: did=%s event=%s enqueued=%d", memberDID, eventType, enqueued)
	}
	return enqueued, nil
}
