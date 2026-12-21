// SPDX-License-Identifier: AGPL-3.0-or-later

package jetstream

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// mockJetstreamServer sends canned events over WebSocket.
func mockJetstreamServer(t *testing.T, events []Event) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Logf("upgrade: %v", err)
			return
		}
		defer conn.Close()
		for _, ev := range events {
			data, _ := json.Marshal(ev)
			if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
				return
			}
		}
		// Keep connection open until client disconnects
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
}

func TestConsumerReceivesAttestations(t *testing.T) {
	record, _ := json.Marshal(Attestation{
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     "2026-03-31T00:00:00Z",
	})

	events := []Event{
		{
			DID:    "did:plc:test",
			TimeUS: 1000,
			Kind:   "commit",
			Commit: &Commit{
				Operation:  "create",
				Collection: "email.atmos.attestation",
				RKey:       "example.com",
				Record:     record,
			},
		},
		{
			DID:    "did:plc:other",
			TimeUS: 2000,
			Kind:   "identity", // Non-commit event, should be ignored
		},
	}

	ts := mockJetstreamServer(t, events)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/subscribe"

	var mu sync.Mutex
	var received []ReceivedAttestation

	handler := func(att ReceivedAttestation) error {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, att)
		return nil
	}

	c := NewConsumer(wsURL, websocket.Dialer{HandshakeTimeout: 10 * time.Second}, handler)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Run in goroutine, expect it to process events then context cancels
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx)
	}()

	// Wait for events to be processed
	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for events")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("got %d attestations, want 1", len(received))
	}
	if received[0].DID != "did:plc:test" {
		t.Errorf("DID = %q, want did:plc:test", received[0].DID)
	}
	if received[0].Domain != "example.com" {
		t.Errorf("Domain = %q", received[0].Domain)
	}
	if received[0].Operation != "create" {
		t.Errorf("Operation = %q, want create", received[0].Operation)
	}
}

func TestConsumerHandlesDelete(t *testing.T) {
	events := []Event{
		{
			DID:    "did:plc:test",
			TimeUS: 3000,
			Kind:   "commit",
			Commit: &Commit{
				Operation:  "delete",
				Collection: "email.atmos.attestation",
				RKey:       "example.com",
			},
		},
	}

	ts := mockJetstreamServer(t, events)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/subscribe"

	var mu sync.Mutex
	var received []ReceivedAttestation

	c := NewConsumer(wsURL, websocket.Dialer{HandshakeTimeout: 10 * time.Second}, func(att ReceivedAttestation) error {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, att)
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delete event")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if received[0].Operation != "delete" {
		t.Errorf("Operation = %q, want delete", received[0].Operation)
	}
	if received[0].RKey != "example.com" {
		t.Errorf("RKey = %q, want example.com", received[0].RKey)
	}
}

func TestConsumerRejectsWrongType(t *testing.T) {
	// Record with wrong $type should be skipped
	wrongType, _ := json.Marshal(Attestation{
		Type:          "com.example.wrong",
		Domain:        "wrong.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     "2026-03-31T00:00:00Z",
	})
	// Record with correct $type should be accepted
	correctType, _ := json.Marshal(Attestation{
		Type:          "email.atmos.attestation",
		Domain:        "correct.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     "2026-03-31T00:00:00Z",
	})

	events := []Event{
		{
			DID: "did:plc:wrong", TimeUS: 1000, Kind: "commit",
			Commit: &Commit{
				Operation: "create", Collection: "email.atmos.attestation",
				RKey: "wrong.com", Record: wrongType,
			},
		},
		{
			DID: "did:plc:correct", TimeUS: 2000, Kind: "commit",
			Commit: &Commit{
				Operation: "create", Collection: "email.atmos.attestation",
				RKey: "correct.com", Record: correctType,
			},
		},
	}

	ts := mockJetstreamServer(t, events)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/subscribe"

	var mu sync.Mutex
	var received []ReceivedAttestation

	c := NewConsumer(wsURL, websocket.Dialer{HandshakeTimeout: 10 * time.Second}, func(att ReceivedAttestation) error {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, att)
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for events")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("got %d attestations, want 1 (wrong $type should be skipped)", len(received))
	}
	if received[0].Domain != "correct.com" {
		t.Errorf("Domain = %q, want correct.com", received[0].Domain)
	}
}

// A failed event must block cursor advancement and processing of later events.
// Reconnecting from that cursor must replay the failed event.
func TestConsumerDoesNotAdvanceCursorPastFailedEvent(t *testing.T) {
	recordA, _ := json.Marshal(Attestation{
		Domain: "fail.com", DKIMSelectors: []string{"default"}, CreatedAt: "2026-03-31T00:00:00Z",
	})
	recordB, _ := json.Marshal(Attestation{
		Domain: "ok.com", DKIMSelectors: []string{"default"}, CreatedAt: "2026-03-31T00:00:00Z",
	})

	events := []Event{
		{
			DID: "did:plc:fail", TimeUS: 1000, Kind: "commit",
			Commit: &Commit{Operation: "create", Collection: "email.atmos.attestation", RKey: "fail.com", Record: recordA},
		},
		{
			DID: "did:plc:ok", TimeUS: 2000, Kind: "commit",
			Commit: &Commit{Operation: "create", Collection: "email.atmos.attestation", RKey: "ok.com", Record: recordB},
		},
	}

	ts := mockJetstreamServer(t, events)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/subscribe"

	var mu sync.Mutex
	var sawFail, sawOK int
	handler := func(att ReceivedAttestation) error {
		mu.Lock()
		defer mu.Unlock()
		if att.Domain == "fail.com" {
			sawFail++
			return fmt.Errorf("simulated transient handler failure")
		}
		sawOK++
		return nil
	}

	c := NewConsumer(wsURL, websocket.Dialer{HandshakeTimeout: 10 * time.Second}, handler)
	// Shorten retry backoff so the test does not wait 3*500ms.
	c.SetCursor(0)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	// Wait until the failed event has been attempted at least once.
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		n := sawFail
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for failed event to be attempted")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	// The cursor must never have advanced to or past the failed event (1000),
	// nor to the later successful event (2000).
	if cur := c.Cursor(); cur >= 1000 {
		t.Fatalf("cursor = %d, want < 1000 (must not advance to/past the failed event)", cur)
	}

	mu.Lock()
	defer mu.Unlock()
	// The successful B event must not have been acknowledged ahead of the
	// still-failing A event in the same connection.
	if sawOK != 0 {
		t.Errorf("handler processed %d ok.com events; the failed fail.com event must block forward progress in-connection", sawOK)
	}
}

func TestConsumerPassesRKey(t *testing.T) {
	record, _ := json.Marshal(Attestation{
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     "2026-03-31T00:00:00Z",
	})

	events := []Event{
		{
			DID: "did:plc:test", TimeUS: 1000, Kind: "commit",
			Commit: &Commit{
				Operation: "create", Collection: "email.atmos.attestation",
				RKey: "custom-rkey-value", Record: record,
			},
		},
	}

	ts := mockJetstreamServer(t, events)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/subscribe"

	var mu sync.Mutex
	var received []ReceivedAttestation

	c := NewConsumer(wsURL, websocket.Dialer{HandshakeTimeout: 10 * time.Second}, func(att ReceivedAttestation) error {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, att)
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()

	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out")
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if received[0].RKey != "custom-rkey-value" {
		t.Errorf("RKey = %q, want custom-rkey-value", received[0].RKey)
	}
}
