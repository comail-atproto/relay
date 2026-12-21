// SPDX-License-Identifier: AGPL-3.0-or-later

package jetstream

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const collection = "email.atmos.attestation"

// Retry brief handler failures with bounded backoff. If retries fail, reconnect
// from the last successfully processed cursor so the failed event is replayed.
// Continuing to a later event could advance the cursor past the failure.
const (
	handlerMaxRetries   = 3
	handlerRetryBackoff = 500 * time.Millisecond
)

// errHandlerExhausted signals that a handler error persisted across all
// in-loop retries, so the connection must be torn down and resumed from the
// last advanced cursor (which sits before the failed event).
var errHandlerExhausted = fmt.Errorf("jetstream: handler retries exhausted; reconnecting from last cursor")

// ReceivedAttestation is a parsed attestation event from the firehose.
type ReceivedAttestation struct {
	DID           string
	RKey          string // atproto record key
	Domain        string
	DKIMSelectors []string
	RelayMember   bool
	CreatedAt     string
	Operation     string // "create", "update", or "delete"
	TimeUS        int64
}

// Handler processes a received attestation event.
type Handler func(ReceivedAttestation) error

// Consumer connects to Jetstream and filters for attestation events.
type Consumer struct {
	url     string
	dialer  websocket.Dialer
	handler Handler

	mu     sync.Mutex
	cursor int64
}

// NewConsumer creates a Jetstream consumer.
func NewConsumer(url string, dialer websocket.Dialer, handler Handler) *Consumer {
	return &Consumer{
		url:     url,
		dialer:  dialer,
		handler: handler,
	}
}

// SetCursor sets the replay cursor (microsecond timestamp).
func (c *Consumer) SetCursor(cursor int64) {
	c.mu.Lock()
	c.cursor = cursor
	c.mu.Unlock()
}

// Cursor returns the last processed event timestamp.
func (c *Consumer) Cursor() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cursor
}

// processWithRetry retries an event with fixed backoff. It returns nil on
// success, ctx.Err() if backoff is cancelled, or errHandlerExhausted after all
// attempts fail. Callers must not advance the cursor on a non-nil return.
func (c *Consumer) processWithRetry(ctx context.Context, att ReceivedAttestation) error {
	var lastErr error
	for attempt := 0; attempt <= handlerMaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(handlerRetryBackoff):
			}
		}
		lastErr = c.handler(att)
		if lastErr == nil {
			return nil
		}
		log.Printf("jetstream: handler error for %s/%s (attempt %d/%d): %v",
			att.DID, att.Domain, attempt+1, handlerMaxRetries+1, lastErr)
	}
	log.Printf("jetstream: handler still failing for %s/%s after %d attempts: %v (cursor NOT advanced; reconnecting to replay)",
		att.DID, att.Domain, handlerMaxRetries+1, lastErr)
	return errHandlerExhausted
}

func (c *Consumer) advanceCursor(timeUS int64) {
	if timeUS > 0 {
		c.mu.Lock()
		c.cursor = timeUS
		c.mu.Unlock()
	}
}

// Run connects to Jetstream and processes events until the context is cancelled.
// It reconnects automatically on connection loss.
func (c *Consumer) Run(ctx context.Context) error {
	for {
		err := c.connect(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			log.Printf("jetstream connection error: %v, reconnecting in 5s", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *Consumer) connect(ctx context.Context) error {
	c.mu.Lock()
	cur := c.cursor
	c.mu.Unlock()

	url := c.url + "?wantedCollections=" + collection
	if cur > 0 {
		url += fmt.Sprintf("&cursor=%d", cur)
	}

	conn, _, err := c.dialer.DialContext(ctx, url, nil)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	// Stop the callback when a connection ends on its own.
	stop := context.AfterFunc(ctx, func() {
		conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		conn.Close()
	})
	defer stop()

	log.Printf("connected to jetstream: %s", c.url)

	for {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}

		var ev Event
		if err := json.Unmarshal(msg, &ev); err != nil {
			log.Printf("jetstream: unmarshal error: %v", err)
			continue
		}

		// Non-commit events: advance cursor and skip
		if ev.Kind != "commit" || ev.Commit == nil {
			c.advanceCursor(ev.TimeUS)
			continue
		}
		// Wrong collection: advance cursor and skip
		if ev.Commit.Collection != collection {
			c.advanceCursor(ev.TimeUS)
			continue
		}

		att := ReceivedAttestation{
			DID:       ev.DID,
			RKey:      ev.Commit.RKey,
			Operation: ev.Commit.Operation,
			TimeUS:    ev.TimeUS,
		}

		// Parse record for create/update operations
		if ev.Commit.Operation != "delete" && ev.Commit.Record != nil {
			var record Attestation
			if err := json.Unmarshal(ev.Commit.Record, &record); err != nil {
				log.Printf("jetstream: unmarshal attestation record: %v", err)
				c.advanceCursor(ev.TimeUS) // Bad record, skip permanently
				continue
			}
			// Validate $type if present (atproto records always have $type)
			if record.Type != "" && record.Type != collection {
				log.Printf("jetstream: unexpected $type %q for %s, skipping", record.Type, ev.DID)
				c.advanceCursor(ev.TimeUS) // Wrong type, skip permanently
				continue
			}
			att.Domain = record.Domain
			att.DKIMSelectors = record.DKIMSelectors
			att.RelayMember = record.RelayMember
			att.CreatedAt = record.CreatedAt
		}

		if err := c.processWithRetry(ctx, att); err != nil {
			// Return without advancing the cursor so reconnect replays this event
			// from the last successfully processed position.
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		c.advanceCursor(ev.TimeUS)
	}
}
