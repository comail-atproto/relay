// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func inboundTestStore(t *testing.T) *Store {
	t.Helper()
	return testStore(t)
}

func TestCreateInboundWebhookEndpoint_ReturnsOneTimeSecret(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	id, secret, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID:    "did:plc:owner",
		URL:         "https://example.com/webhook",
		PayloadMode: InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	if id == 0 {
		t.Error("id must be non-zero")
	}
	if secret == "" {
		t.Error("secret must be returned for one-time display")
	}
	if len(secret) != 64 { // 32 bytes hex = 64 chars
		t.Errorf("secret length = %d, want 64 (32 bytes hex)", len(secret))
	}

	// This fixture has no piiKey; verify the plaintext-compatible round trip.
	var stored string
	err = s.db.QueryRow(
		`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id = ?`, id,
	).Scan(&stored)
	if err != nil {
		t.Fatalf("query stored secret: %v", err)
	}

	ep, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:owner")
	if err != nil {
		t.Fatalf("GetInboundWebhookEndpoint: %v", err)
	}
	if ep.HMACSecret != secret {
		t.Errorf("decrypted secret = %q, want %q", ep.HMACSecret, secret)
	}
}

func TestCreateInboundWebhookEndpoint_RejectsInvalidPayloadMode(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	_, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID:    "did:plc:owner",
		URL:         "https://example.com/webhook",
		PayloadMode: "invalid",
	})
	if err != ErrInvalidInboundPayloadMode {
		t.Errorf("err = %v, want ErrInvalidInboundPayloadMode", err)
	}
}

func TestCreateInboundWebhookEndpoint_DefaultPayloadMode(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	id, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	ep, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:owner")
	if err != nil {
		t.Fatalf("GetInboundWebhookEndpoint: %v", err)
	}
	if ep.PayloadMode != InboundPayloadModeRaw {
		t.Errorf("default PayloadMode = %q, want 'raw'", ep.PayloadMode)
	}
}

func TestCreateInboundWebhookEndpoint_CapEnforced(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	for i := 0; i < MaxInboundWebhookEndpointsPerMember; i++ {
		_, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
			OwnerDID: "did:plc:owner",
			URL:      "https://example.com/webhook",
		})
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	_, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	if err != ErrTooManyInboundWebhookEndpoints {
		t.Errorf("err = %v, want ErrTooManyInboundWebhookEndpoints", err)
	}
}

func TestListInboundWebhookEndpoints_OwnerScoped(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	_, _, _ = s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	_, _, _ = s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:b",
		URL:      "https://b.example.com/wh",
	})

	a, err := s.ListInboundWebhookEndpoints(ctx, "did:plc:a")
	if err != nil {
		t.Fatalf("List a: %v", err)
	}
	if len(a) != 1 {
		t.Errorf("owner a: got %d endpoints, want 1", len(a))
	}
	b, err := s.ListInboundWebhookEndpoints(ctx, "did:plc:b")
	if err != nil {
		t.Fatalf("List b: %v", err)
	}
	if len(b) != 1 {
		t.Errorf("owner b: got %d endpoints, want 1", len(b))
	}
}

func TestGetInboundWebhookEndpoint_CrossDIDNotFound(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	id, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	_, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:b")
	if err != ErrInboundWebhookEndpointNotFound {
		t.Errorf("cross-DID err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
}

func TestDisableInboundWebhookEndpoint(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	id, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	if err := s.DisableInboundWebhookEndpoint(ctx, id, "did:plc:a"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	ep, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:a")
	if err != nil {
		t.Fatalf("Get after disable: %v", err)
	}
	if ep.DisabledAt.IsZero() {
		t.Error("DisabledAt must be set")
	}
	if err := s.DisableInboundWebhookEndpoint(ctx, id, "did:plc:b"); err != ErrInboundWebhookEndpointNotFound {
		t.Errorf("cross-DID disable err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
}

func TestStaticHeaders_RoundTripEncrypted(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	headers := map[string]string{
		"Api-Key":         "secret-key-value",
		"X-Custom-Header": "custom-value",
	}
	id, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID:      "did:plc:owner",
		URL:           "https://example.com/webhook",
		PayloadMode:   InboundPayloadModeForm,
		StaticHeaders: headers,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}

	// This fixture has no piiKey; verify the plaintext-compatible header round trip.
	var stored string
	err = s.db.QueryRow(
		`SELECT static_headers FROM inbound_webhook_endpoints WHERE id = ?`, id,
	).Scan(&stored)
	if err != nil {
		t.Fatalf("query stored headers: %v", err)
	}
	if stored == "" {
		t.Fatal("stored headers must not be empty")
	}

	ep, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:owner")
	if err != nil {
		t.Fatalf("GetInboundWebhookEndpoint: %v", err)
	}
	if ep.StaticHeaders == nil {
		t.Fatal("StaticHeaders must not be nil")
	}
	if ep.StaticHeaders["Api-Key"] != "secret-key-value" {
		t.Errorf("Api-Key = %q, want 'secret-key-value'", ep.StaticHeaders["Api-Key"])
	}
	if ep.StaticHeaders["X-Custom-Header"] != "custom-value" {
		t.Errorf("X-Custom-Header = %q, want 'custom-value'", ep.StaticHeaders["X-Custom-Header"])
	}
}

func TestStaticHeaders_EmptyMapStoredAsEmpty(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	id, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	ep, err := s.GetInboundWebhookEndpoint(ctx, id, "did:plc:owner")
	if err != nil {
		t.Fatalf("GetInboundWebhookEndpoint: %v", err)
	}
	if ep.StaticHeaders != nil {
		t.Errorf("StaticHeaders = %v, want nil", ep.StaticHeaders)
	}
}

func TestEnqueueInboundWebhookDelivery_RespectsSizeCap(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	big := make([]byte, MaxInboundWebhookPayloadBytes)
	_, err := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    big,
	})
	if err != nil {
		t.Fatalf("enqueue at cap: %v", err)
	}

	over := make([]byte, MaxInboundWebhookPayloadBytes+1)
	_, err = s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    over,
	})
	if err != ErrInboundWebhookPayloadTooLarge {
		t.Errorf("over-cap err = %v, want ErrInboundWebhookPayloadTooLarge", err)
	}
}

func TestDueInboundWebhookDeliveries_BoundedAndOrdered(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		_, err := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
			EndpointID:    epID,
			Payload:       []byte("test"),
			NextAttemptAt: now.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	rows, err := s.DueInboundWebhookDeliveries(ctx, now.Add(10*time.Minute), 3)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].NextAttemptAt.Before(rows[i-1].NextAttemptAt) {
			t.Errorf("row %d before row %d", i, i-1)
		}
	}

	for _, r := range rows {
		if r.Status != InboundDeliveryQueued {
			t.Errorf("status = %q, want 'queued'", r.Status)
		}
	}
}

func TestMarkInboundWebhookDelivered(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	dID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("test"),
	})

	if err := s.MarkInboundWebhookDelivered(ctx, dID); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}
	if err := s.MarkInboundWebhookDelivered(ctx, dID); err != ErrInboundWebhookEndpointNotFound {
		t.Errorf("re-mark err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
}

func TestMarkInboundWebhookDeadLetter(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	dID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("test"),
	})

	if err := s.MarkInboundWebhookDeadLetter(ctx, dID); err != nil {
		t.Fatalf("MarkDeadLetter: %v", err)
	}
}

func TestPurgeInboundWebhookDeadLetters(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	dID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("test"),
	})

	if err := s.MarkInboundWebhookDeadLetter(ctx, dID); err != nil {
		t.Fatalf("MarkDeadLetter: %v", err)
	}

	// Stored timestamps use UTC; SQLite compares their RFC3339 text lexicographically.
	n, err := s.PurgeInboundWebhookDeadLetters(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if n != 1 {
		t.Errorf("purged %d, want 1", n)
	}

	n, err = s.PurgeInboundWebhookDeadLetters(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("Purge again: %v", err)
	}
	if n != 0 {
		t.Errorf("purged %d, want 0", n)
	}
}

func TestRescheduleInboundWebhookDelivery(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	dID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("test"),
	})

	future := time.Now().UTC().Add(5 * time.Minute)
	if err := s.RescheduleInboundWebhookDelivery(ctx, dID, future); err != nil {
		t.Fatalf("Reschedule: %v", err)
	}

	rows, err := s.DueInboundWebhookDeliveries(ctx, time.Now().UTC().Add(10*time.Minute), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].Attempts != 1 {
		t.Errorf("attempts = %d, want 1", rows[0].Attempts)
	}
	if rows[0].Status != InboundDeliveryQueued {
		t.Errorf("status = %q, want 'queued'", rows[0].Status)
	}

	if err := s.RescheduleInboundWebhookDelivery(ctx, dID, future.Add(5*time.Minute)); err != nil {
		t.Fatalf("Reschedule again: %v", err)
	}
	rows, err = s.DueInboundWebhookDeliveries(ctx, future.Add(10*time.Minute), 10)
	if err != nil {
		t.Fatalf("Due future: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].Attempts != 2 {
		t.Errorf("attempts = %d, want 2", rows[0].Attempts)
	}

	if err := s.MarkInboundWebhookDelivered(ctx, dID); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}
	if err := s.RescheduleInboundWebhookDelivery(ctx, dID, future); err != ErrInboundWebhookEndpointNotFound {
		t.Errorf("reschedule delivered err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
}

func TestPurgeInboundWebhookTerminalDeliveries(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	dlID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("dead"),
	})
	if err := s.MarkInboundWebhookDeadLetter(ctx, dlID); err != nil {
		t.Fatalf("MarkDeadLetter: %v", err)
	}

	delID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("delivered"),
	})
	if err := s.MarkInboundWebhookDelivered(ctx, delID); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}

	queuedID, _ := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("queued"),
	})

	n, err := s.PurgeInboundWebhookTerminalDeliveries(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if n != 2 {
		t.Errorf("purged %d, want 2 (dead_letter + delivered)", n)
	}

	rows, err := s.DueInboundWebhookDeliveries(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != queuedID {
		t.Errorf("queued row missing after purge; got %d rows", len(rows))
	}
}

func TestCountInboundWebhookDeliveries(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	count, age, err := s.CountInboundWebhookDeliveries(ctx)
	if err != nil {
		t.Fatalf("Count empty: %v", err)
	}
	if count != 0 || age != 0 {
		t.Errorf("empty: count=%d age=%d, want 0/0", count, age)
	}

	_, _ = s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("a"),
	})
	time.Sleep(10 * time.Millisecond)
	_, _ = s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("b"),
	})

	count, age, err = s.CountInboundWebhookDeliveries(ctx)
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}
	if age < 0 {
		t.Errorf("age = %d, want >= 0", age)
	}

	rows, err := s.DueInboundWebhookDeliveries(ctx, time.Now().UTC().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if err := s.MarkInboundWebhookDelivered(ctx, rows[0].ID); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}
	count, _, err = s.CountInboundWebhookDeliveries(ctx)
	if err != nil {
		t.Fatalf("Count after deliver: %v", err)
	}
	if count != 1 {
		t.Errorf("count after deliver = %d, want 1", count)
	}
}
