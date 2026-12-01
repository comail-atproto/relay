// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"strings"
	"testing"
	"time"
)

func newWebhookTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestNormalizeEventFilter(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", LegacyWebhookDeliveryEventFilter, false},
		{",", LegacyWebhookDeliveryEventFilter, false},
		{" , , ", LegacyWebhookDeliveryEventFilter, false},
		{"*", "*", false},
		{"  *  ", "*", false},
		{"message.delivered", "message.delivered", false},
		{"message.delivered,message.bounced", "message.delivered,message.bounced", false},
		{"message.delivered, message.bounced, message.delivered", "message.delivered,message.bounced", false},
		{"unknown.event", "", true},
		{"message.delivered,bogus", "", true},
	}
	for _, c := range cases {
		got, err := NormalizeEventFilter(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("NormalizeEventFilter(%q) = %q, want error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeEventFilter(%q): unexpected err %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("NormalizeEventFilter(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeEventFilterAcceptsMemberHealthEvents(t *testing.T) {
	want := strings.Join([]string{
		WebhookEventAccountSuspended,
		WebhookEventAccountReactivated,
		WebhookEventDomainPaused,
		WebhookEventDomainUnpaused,
		WebhookEventPolicyApplied,
		WebhookEventPolicyCleared,
		WebhookEventSubmissionRejected,
		WebhookEventSubmissionThrottled,
	}, ",")

	got, err := NormalizeEventFilter(want)
	if err != nil {
		t.Fatalf("NormalizeEventFilter(member health events): %v", err)
	}
	if got != want {
		t.Fatalf("NormalizeEventFilter(member health events) = %q, want %q", got, want)
	}
}

func TestNormalizeEventFilterAcceptsDomainVerified(t *testing.T) {
	got, err := NormalizeEventFilter("domain.verified")
	if err != nil {
		t.Fatalf("NormalizeEventFilter(domain.verified): %v", err)
	}
	if got != WebhookEventDomainVerified {
		t.Fatalf("NormalizeEventFilter(domain.verified) = %q", got)
	}
	// Clients that omit a filter keep the legacy message-only set.
	if FilterMatches(LegacyWebhookDeliveryEventFilter, WebhookEventDomainVerified) {
		t.Fatal("legacy default filter must not silently gain domain.verified")
	}
}

func TestFilterMatches(t *testing.T) {
	cases := []struct {
		filter string
		event  string
		want   bool
	}{
		{"*", "message.delivered", true},
		{"*", "anything", true},
		{"", "message.delivered", false},
		{"message.delivered", "message.delivered", true},
		{"message.delivered", "message.bounced", false},
		{"message.delivered,message.bounced", "message.bounced", true},
		{"message.delivered, message.bounced", "message.bounced", true},
		{"message.delivered,message.bounced", "message.complained", false},
	}
	for _, c := range cases {
		if got := FilterMatches(c.filter, c.event); got != c.want {
			t.Errorf("FilterMatches(%q, %q) = %v, want %v", c.filter, c.event, got, c.want)
		}
	}
}

func TestWebhookEndpointCRUD(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := context.Background()

	secret, err := NewWebhookSecret()
	if err != nil {
		t.Fatalf("NewWebhookSecret: %v", err)
	}
	if len(secret) != 64 {
		t.Fatalf("secret length = %d, want 64 hex chars", len(secret))
	}

	e := &WebhookEndpoint{
		MemberDID:   "did:plc:alice",
		URL:         "https://example.com/hook",
		Secret:      secret,
		EventFilter: "*",
		Active:      1,
		Description: "primary",
	}
	id, err := s.CreateWebhookEndpoint(ctx, e)
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero id")
	}

	bad := &WebhookEndpoint{ID: id, MemberDID: "did:plc:alice", URL: "https://example.com/hook", EventFilter: "bogus", Active: 1}
	if err := s.UpdateWebhookEndpoint(ctx, bad); err == nil {
		t.Error("expected error for unknown event filter, got nil")
	}

	upd := &WebhookEndpoint{ID: id, MemberDID: "did:plc:alice", URL: "https://example.com/hook2", EventFilter: "message.bounced,message.complained", Active: 1, Description: "secondary"}
	if err := s.UpdateWebhookEndpoint(ctx, upd); err != nil {
		t.Fatalf("UpdateWebhookEndpoint: %v", err)
	}

	got, err := s.GetWebhookEndpoint(ctx, id, "did:plc:alice")
	if err != nil {
		t.Fatalf("GetWebhookEndpoint: %v", err)
	}
	if got.URL != "https://example.com/hook2" || got.EventFilter != "message.bounced,message.complained" || got.Description != "secondary" {
		t.Errorf("update not applied: %+v", got)
	}

	if _, err := s.GetWebhookEndpoint(ctx, id, "did:plc:eve"); err != ErrWebhookEndpointNotFound {
		t.Errorf("cross-DID Get: err = %v, want ErrWebhookEndpointNotFound", err)
	}

	newSecret, err := s.RotateWebhookEndpointSecret(ctx, id, "did:plc:alice")
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if newSecret == secret {
		t.Error("rotated secret matches original")
	}
	got2, _ := s.GetWebhookEndpoint(ctx, id, "did:plc:alice")
	if got2.Secret != newSecret {
		t.Errorf("rotated secret not persisted")
	}

	list, err := s.ListWebhookEndpoints(ctx, "did:plc:alice")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != id {
		t.Errorf("List: %d rows, want 1", len(list))
	}

	if err := s.DeleteWebhookEndpoint(ctx, id, "did:plc:eve"); err != ErrWebhookEndpointNotFound {
		t.Errorf("cross-DID Delete: err = %v, want ErrWebhookEndpointNotFound", err)
	}
	if err := s.DeleteWebhookEndpoint(ctx, id, "did:plc:alice"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestListWebhookEndpointsForOutboxDoesNotDecryptSigningSecret(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := context.Background()
	secret, _ := NewWebhookSecret()
	id, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: "did:plc:outbox", URL: "https://example.com/hook", Secret: secret,
		EventFilter: WebhookEventPolicyApplied, Active: WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE webhook_endpoints SET secret = 'ENC:corrupt' WHERE id = ?`, id); err != nil {
		t.Fatalf("corrupt webhook secret: %v", err)
	}

	endpoints, err := s.ListWebhookEndpointsForOutbox(ctx, "did:plc:outbox")
	if err != nil {
		t.Fatalf("ListWebhookEndpointsForOutbox must ignore unrelated secret corruption: %v", err)
	}
	if len(endpoints) != 1 || endpoints[0].ID != id || endpoints[0].Secret != "" {
		t.Fatalf("outbox endpoints = %+v, want narrow metadata only", endpoints)
	}
}

func TestWebhookDeliveryQueue(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := context.Background()

	secret, _ := NewWebhookSecret()
	id, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: "did:plc:alice", URL: "https://example.com/hook", Secret: secret,
		EventFilter: "*", Active: 1,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	d := &WebhookDelivery{
		EndpointID:     id,
		MemberDID:      "did:plc:alice",
		EventType:      WebhookEventMessageBounced,
		Payload:        []byte(`{"type":"message.bounced"}`),
		IdempotencyKey: "feedback:42",
	}
	delivID, err := s.EnqueueWebhookDelivery(ctx, d)
	if err != nil {
		t.Fatalf("EnqueueWebhookDelivery: %v", err)
	}
	if !strings.HasPrefix(delivID, "wd_") {
		t.Errorf("delivery id %q does not have wd_ prefix", delivID)
	}

	// A repeated source key must return the original delivery ID.
	d2 := &WebhookDelivery{
		EndpointID:     id,
		MemberDID:      "did:plc:alice",
		EventType:      WebhookEventMessageBounced,
		Payload:        []byte(`{"type":"message.bounced","duplicate":true}`),
		IdempotencyKey: "feedback:42",
	}
	dup, err := s.EnqueueWebhookDelivery(ctx, d2)
	if err != nil {
		t.Fatalf("dedup enqueue: %v", err)
	}
	if dup != delivID {
		t.Errorf("dedup enqueue id = %q, want %q", dup, delivID)
	}

	pending, err := s.ClaimPendingWebhookDeliveries(ctx, time.Now().UTC(), 10)
	if err != nil {
		t.Fatalf("ClaimPending: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != delivID {
		t.Errorf("ClaimPending: %d rows", len(pending))
	}

	future := time.Now().UTC().Add(time.Hour)
	if err := s.MarkWebhookDeliveryRetry(ctx, delivID, id, 500, "boom", future, false); err != nil {
		t.Fatalf("MarkRetry: %v", err)
	}
	pending2, _ := s.ClaimPendingWebhookDeliveries(ctx, time.Now().UTC(), 10)
	if len(pending2) != 0 {
		t.Errorf("expected no pending after future schedule, got %d", len(pending2))
	}

	// Replay gets a fresh receiver-visible ID and leaves the original row unchanged.
	newDelivID, err := s.ReplayWebhookDelivery(ctx, delivID, "did:plc:alice")
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if newDelivID == delivID || newDelivID == "" {
		t.Fatalf("Replay must return a fresh delivery id (was %q, now %q)", delivID, newDelivID)
	}
	replayed, err := s.GetWebhookDelivery(ctx, newDelivID, "did:plc:alice")
	if err != nil {
		t.Fatalf("GetDelivery(new): %v", err)
	}
	if replayed.AttemptCount != 0 || replayed.Status() != "pending" {
		t.Errorf("replay state wrong: attempts=%d status=%s", replayed.AttemptCount, replayed.Status())
	}

	if err := s.MarkWebhookDeliverySucceeded(ctx, newDelivID, id, 200); err != nil {
		t.Fatalf("MarkSucceeded: %v", err)
	}
	got2, _ := s.GetWebhookDelivery(ctx, newDelivID, "did:plc:alice")
	if got2.Status() != "delivered" {
		t.Errorf("status = %q, want delivered", got2.Status())
	}

	ep, _ := s.GetWebhookEndpoint(ctx, id, "did:plc:alice")
	if ep.DeliveredCount != 1 || ep.FailedCount != 1 {
		t.Errorf("endpoint counters: delivered=%d failed=%d (want 1/1)", ep.DeliveredCount, ep.FailedCount)
	}

	d3 := &WebhookDelivery{
		EndpointID: id, MemberDID: "did:plc:alice",
		EventType: WebhookEventMessageDelivered,
		Payload:   []byte(`{}`), IdempotencyKey: "msg:1",
	}
	deadID, _ := s.EnqueueWebhookDelivery(ctx, d3)
	if err := s.MarkWebhookDeliveryRetry(ctx, deadID, id, 0, "transport: refused", time.Now().UTC(), true); err != nil {
		t.Fatalf("MarkRetry dead: %v", err)
	}
	got3, _ := s.GetWebhookDelivery(ctx, deadID, "did:plc:alice")
	if got3.Status() != "dead" {
		t.Errorf("dead status = %q", got3.Status())
	}

	if _, err := s.GetWebhookDelivery(ctx, delivID, "did:plc:eve"); err != ErrWebhookDeliveryNotFound {
		t.Errorf("cross-DID GetDelivery: err = %v", err)
	}

	list, _ := s.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 0, 0)
	if len(list) != 3 {
		t.Errorf("List: %d rows, want 3 (original + replay + dead)", len(list))
	}
	listScoped, _ := s.ListWebhookDeliveries(ctx, "did:plc:alice", id, 0, 0)
	if len(listScoped) != 3 {
		t.Errorf("Scoped List: %d rows, want 3", len(listScoped))
	}
	listEve, _ := s.ListWebhookDeliveries(ctx, "did:plc:eve", 0, 0, 0)
	if len(listEve) != 0 {
		t.Errorf("Eve List: %d rows, want 0", len(listEve))
	}
}

// The per-member endpoint cap bounds dispatcher fan-out.
func TestCreateWebhookEndpointCap(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := context.Background()
	const did = "did:plc:alice"

	for i := 0; i < MaxWebhookEndpointsPerMember; i++ {
		secret, _ := NewWebhookSecret()
		if _, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
			MemberDID: did, URL: "https://example.com/h", Secret: secret,
			EventFilter: "*", Active: WebhookEndpointActive,
		}); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}

	secret, _ := NewWebhookSecret()
	_, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: did, URL: "https://example.com/h", Secret: secret,
		EventFilter: "*", Active: WebhookEndpointActive,
	})
	if err != ErrTooManyWebhookEndpoints {
		t.Fatalf("over-cap Create: err = %v, want ErrTooManyWebhookEndpoints", err)
	}

	if _, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: "did:plc:bob", URL: "https://example.com/h", Secret: secret,
		EventFilter: "*", Active: WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("different-DID Create: %v", err)
	}

	list, _ := s.ListWebhookEndpoints(ctx, did)
	if err := s.DeleteWebhookEndpoint(ctx, list[0].ID, did); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: did, URL: "https://example.com/after-delete", Secret: secret,
		EventFilter: "*", Active: WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("post-delete Create: %v", err)
	}
}
