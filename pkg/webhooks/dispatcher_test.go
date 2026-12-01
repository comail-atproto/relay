// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func newDispatcherTestStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func mustCreateEndpoint(t *testing.T, s *relaystore.Store, did, url string) *relaystore.WebhookEndpoint {
	t.Helper()
	secret, _ := relaystore.NewWebhookSecret()
	e := &relaystore.WebhookEndpoint{
		MemberDID: did, URL: url, Secret: secret, EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	}
	if _, err := s.CreateWebhookEndpoint(context.Background(), e); err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	return e
}

func TestSignAndVerifyRoundtrip(t *testing.T) {
	secret := []byte("topsecret")
	body := []byte(`{"type":"message.delivered"}`)
	now := time.Now()
	header := Sign(secret, now.Unix(), body)
	if !strings.HasPrefix(header, "t=") || !strings.Contains(header, ",v1=") {
		t.Fatalf("signature header malformed: %q", header)
	}
	if err := Verify(secret, header, body, now, time.Minute); err != nil {
		t.Errorf("Verify: %v", err)
	}
	if err := Verify(secret, header, []byte(`{"tampered":true}`), now, time.Minute); err == nil {
		t.Error("expected verify to fail for tampered body")
	}
	if err := Verify(secret, header, body, now.Add(10*time.Minute), time.Minute); err == nil {
		t.Error("expected verify to fail for stale signature")
	}
	if err := Verify([]byte("other"), header, body, now, time.Minute); err == nil {
		t.Error("expected verify to fail for wrong secret")
	}
}

// Epoch zero is valid and must reach the timestamp tolerance check.
func TestVerifyAcceptsEpochZeroTimestamp(t *testing.T) {
	secret := []byte("topsecret")
	body := []byte(`{"type":"message.delivered"}`)
	header := Sign(secret, 0, body)
	if err := Verify(secret, header, body, time.Unix(0, 0), time.Minute); err != nil {
		t.Errorf("Verify of correctly-signed t=0 header within tolerance: got %v, want nil", err)
	}
}

func TestVerifyMissingTimestampStillMalformed(t *testing.T) {
	secret := []byte("topsecret")
	body := []byte(`{"type":"message.delivered"}`)
	err := Verify(secret, "v1=deadbeef", body, time.Unix(0, 0), time.Minute)
	if err == nil {
		t.Fatal("expected error for header with no t= part, got nil")
	}
	if err.Error() != "malformed signature" {
		t.Errorf("error = %q, want %q", err.Error(), "malformed signature")
	}
}

func TestVerifyEmptyV1StillMalformed(t *testing.T) {
	secret := []byte("topsecret")
	body := []byte(`{"type":"message.delivered"}`)
	err := Verify(secret, "t=123,v1=", body, time.Unix(123, 0), time.Minute)
	if err == nil {
		t.Fatal("expected error for empty v1 part, got nil")
	}
	if err.Error() != "malformed signature" {
		t.Errorf("error = %q, want %q", err.Error(), "malformed signature")
	}
}

func TestVerifyEpochZeroOutOfToleranceIsToleranceError(t *testing.T) {
	secret := []byte("topsecret")
	body := []byte(`{"type":"message.delivered"}`)
	header := Sign(secret, 0, body)
	err := Verify(secret, header, body, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("expected out-of-tolerance error for epoch-zero header at current time, got nil")
	}
	if !strings.Contains(err.Error(), "out of tolerance") {
		t.Errorf("error = %q, want it to contain %q", err.Error(), "out of tolerance")
	}
}

func TestValidateEndpointURL(t *testing.T) {
	longSafe := "https://example.com/" + strings.Repeat("a", MaxEndpointURLBytes-len("https://example.com/"))
	cases := []struct {
		name           string
		url            string
		allowPrivate   bool
		wantErrContain string
	}{
		{"https plain", "https://example.com/hook", false, ""},
		{"http rejected in prod", "http://example.com/hook", false, "http:// not allowed"},
		{"http allowed in dev", "http://example.com/hook", true, ""},
		{"unsupported ftp", "ftp://example.com/hook", false, "unsupported scheme"},
		{"unsupported gibberish", "not a url", false, "unsupported scheme"},
		{"missing host", "https://", false, "missing host"},

		// URL credentials could leak into logs and must be rejected.
		{"userinfo rejected (user only)", "https://user@example.com/hook", false, "userinfo"},
		{"userinfo rejected (user:pass)", "https://user:pass@example.com/hook", false, "userinfo"},
		{"userinfo rejected on http even in dev", "http://user:pass@example.com/hook", true, "userinfo"},

		{"oversize url rejected", "https://example.com/" + strings.Repeat("a", MaxEndpointURLBytes), false, "too long"},
		{"at-boundary url accepted", longSafe, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateEndpointURL(c.url, c.allowPrivate)
			if c.wantErrContain == "" {
				if err != nil {
					t.Errorf("ValidateEndpointURL(%q, %v) unexpected err: %v", c.url, c.allowPrivate, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErrContain) {
				t.Errorf("ValidateEndpointURL(%q, %v) err = %v, want contains %q", c.url, c.allowPrivate, err, c.wantErrContain)
			}
		})
	}
}

func TestDispatcherSSRFGuardE2E(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	// A listening TLS receiver distinguishes SSRF rejection from connection refusal;
	// the default client must block the resolved loopback address before dialing.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	mustCreateEndpoint(t, store, "did:plc:alice", srv.URL)
	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:1", nil)

	d := New(store)
	d.RunOnce(ctx)

	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 {
		t.Fatalf("expected 1 delivery row, got %d", len(list))
	}
	got := list[0]
	if got.Status() == "delivered" {
		t.Fatalf("delivery SUCCEEDED against loopback — SSRF guard is bypassed (status=%q, lastStatus=%d)", got.Status(), got.LastStatus)
	}
	low := strings.ToLower(got.LastError)
	if !strings.Contains(low, "ssrf") && !strings.Contains(low, "disallowed") {
		t.Errorf("expected last_error to mention ssrf/disallowed, got %q", got.LastError)
	}
}

func TestDispatcherDisabledEndpointDeadLettersImmediately(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	secret, _ := relaystore.NewWebhookSecret()
	_, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: "did:plc:alice", URL: "https://example.com/hook", Secret: secret,
		EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageDelivered, "msg:1", nil)
	eps, _ := store.ListWebhookEndpoints(ctx, "did:plc:alice")
	eps[0].Active = relaystore.WebhookEndpointDisabled
	if err := store.UpdateWebhookEndpoint(ctx, eps[0]); err != nil {
		t.Fatalf("disable: %v", err)
	}

	clk := time.Now().UTC()
	d := New(store, WithClock(func() time.Time { return clk }))
	d.RunOnce(ctx) // single tick — must dead-letter, not schedule a retry.

	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 {
		t.Fatalf("expected 1 delivery, got %d", len(list))
	}
	got := list[0]
	if got.Status() != "dead" {
		t.Errorf("disabled endpoint delivery status = %q after single tick, want dead (disabled endpoints must not be retried)", got.Status())
	}
	if !strings.Contains(got.LastError, "disabled") {
		t.Errorf("last_error = %q, want to mention 'disabled'", got.LastError)
	}
}

func TestDispatcherDeliversAndSigns(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	var hitCount atomic.Int32
	var gotSig, gotEvent, gotDelivery string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		gotSig = r.Header.Get("X-Atmos-Signature")
		gotEvent = r.Header.Get("X-Atmos-Event")
		gotDelivery = r.Header.Get("X-Atmos-Delivery")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	ep := mustCreateEndpoint(t, store, "did:plc:alice", srv.URL)
	got, err := store.GetWebhookEndpoint(ctx, 1, "did:plc:alice")
	if err != nil {
		t.Fatalf("GetWebhookEndpoint: %v", err)
	}
	ep.ID = got.ID

	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:1",
		map[string]any{"recipient": "bob@example.org", "bounceType": "hard"})

	d := New(store, WithHTTPClient(srv.Client()), WithAllowPrivateNet())
	d.RunOnce(ctx)

	if got := hitCount.Load(); got != 1 {
		t.Fatalf("hit count = %d, want 1", got)
	}
	if gotEvent != relaystore.WebhookEventMessageBounced {
		t.Errorf("X-Atmos-Event = %q, want %q", gotEvent, relaystore.WebhookEventMessageBounced)
	}
	if gotDelivery == "" {
		t.Error("X-Atmos-Delivery header empty")
	}

	if err := Verify([]byte(ep.Secret), gotSig, gotBody, time.Now(), 5*time.Minute); err != nil {
		t.Errorf("signature verify: %v", err)
	}

	var p Payload
	if err := json.Unmarshal(gotBody, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if p.Type != relaystore.WebhookEventMessageBounced || p.MemberDID != "did:plc:alice" || p.MemberDomain != "example.com" {
		t.Errorf("payload fields wrong: %+v", p)
	}
	if p.Data["recipient"] != "bob@example.org" {
		t.Errorf("payload data missing recipient")
	}

	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 || list[0].Status() != "delivered" {
		t.Errorf("delivery status not stamped; got %d rows", len(list))
	}
}

func TestDispatcherRetriesOn5xxThenDeadLetters(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	mustCreateEndpoint(t, store, "did:plc:alice", srv.URL)
	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:42", nil)

	// Advance an injected clock instead of sleeping through backoff.
	clk := time.Now().UTC()
	d := New(store, WithHTTPClient(srv.Client()), WithAllowPrivateNet(),
		WithClock(func() time.Time { return clk }))

	for i := 0; i < relaystore.MaxWebhookAttempts+1; i++ {
		d.RunOnce(ctx)
		clk = clk.Add(48 * time.Hour) // skip past whatever backoff scheduled
	}

	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 {
		t.Fatalf("expected 1 delivery, got %d", len(list))
	}
	got := list[0]
	if got.Status() != "dead" {
		t.Errorf("status = %q, want dead", got.Status())
	}
	if got.AttemptCount < relaystore.MaxWebhookAttempts {
		t.Errorf("attempt_count = %d, want >= %d", got.AttemptCount, relaystore.MaxWebhookAttempts)
	}
}

func TestDispatcherEndpointFilterSkipsNonMatching(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	secret, _ := relaystore.NewWebhookSecret()
	_, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: "did:plc:alice", URL: srv.URL, Secret: secret,
		EventFilter: relaystore.WebhookEventMessageBounced,
		Active:      relaystore.WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageDelivered, "msg:1", nil)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:1", nil)

	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 {
		t.Fatalf("expected 1 enqueued delivery (filter mismatch should skip), got %d", len(list))
	}
	if list[0].EventType != relaystore.WebhookEventMessageBounced {
		t.Errorf("enqueued wrong event: %s", list[0].EventType)
	}
}

func TestEmitterDropsOversizePayload(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:alice", "https://example.com/hook")

	huge := strings.Repeat("A", 100*1024)
	emitter := NewEmitter(store)
	n := emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:huge",
		map[string]any{"diagnostic": huge})
	if n != 0 {
		t.Errorf("oversize Emit must enqueue 0 rows, got %d", n)
	}
	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 0 {
		t.Errorf("oversize event leaked into the queue: %d rows persisted", len(list))
	}
}

func TestEmitterAcceptsTypicalPayload(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:alice", "https://example.com/hook")

	emitter := NewEmitter(store)
	n := emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:typical",
		map[string]any{
			"recipient":  "bob@example.org",
			"bounceType": "hard",
			"smtpCode":   550,
			"diagnostic": "550 5.1.1 user unknown",
		})
	if n != 1 {
		t.Errorf("typical Emit must enqueue 1 row, got %d", n)
	}
}

func TestEmitterIdempotency(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:alice", "https://example.com/hook")

	emitter := NewEmitter(store)
	n1 := emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:42", nil)
	n2 := emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageBounced, "feedback:42", nil)
	if n1 != 1 || n2 != 0 {
		t.Errorf("idempotency: first=%d (want 1), second=%d (want 0)", n1, n2)
	}
	list, _ := store.ListWebhookDeliveries(ctx, "did:plc:alice", 0, 10, 0)
	if len(list) != 1 {
		t.Errorf("expected dedupe to single row, got %d", len(list))
	}
}

func TestEmitterStrictReturnsStoreFailure(t *testing.T) {
	store := newDispatcherTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	emitter := NewEmitter(store)
	if _, err := emitter.EmitStrict(context.Background(), "did:plc:alice", "example.com", relaystore.WebhookEventPolicyApplied, "policy:1", nil); err == nil {
		t.Fatal("EmitStrict swallowed endpoint-list failure")
	}
}

func TestDispatcherDoesNotFireForDisabledEndpoint(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	secret, _ := relaystore.NewWebhookSecret()
	_, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: "did:plc:alice", URL: srv.URL, Secret: secret,
		EventFilter: "*", Active: relaystore.WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	// Disabling an endpoint must also block deliveries already enqueued.
	emitter := NewEmitter(store)
	emitter.Emit(ctx, "did:plc:alice", "example.com", relaystore.WebhookEventMessageDelivered, "msg:1", nil)
	list, _ := store.ListWebhookEndpoints(ctx, "did:plc:alice")
	if len(list) != 1 {
		t.Fatal("expected one endpoint")
	}
	list[0].Active = relaystore.WebhookEndpointDisabled
	if err := store.UpdateWebhookEndpoint(ctx, list[0]); err != nil {
		t.Fatalf("disable endpoint: %v", err)
	}

	d := New(store, WithHTTPClient(srv.Client()), WithAllowPrivateNet())
	d.RunOnce(ctx)
	if hits.Load() != 0 {
		t.Errorf("disabled endpoint was POSTed (hits=%d)", hits.Load())
	}
}
