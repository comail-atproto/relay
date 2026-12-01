// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

// fakeSink records every alert the handler tries to fire so tests can
// assert which (event, payload) combinations produce which alerts.
type fakeSink struct {
	mu     sync.Mutex
	alerts []alert
}

func (f *fakeSink) Post(_ context.Context, a alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts = append(f.alerts, a)
	return nil
}

func (f *fakeSink) wait(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		got := len(f.alerts)
		f.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected %d alerts, sink only saw %d", want, len(f.alerts))
}

// frozen returns a fixed-time `now` function so signature tolerance
// checks are deterministic. Far enough from epoch that the relay's
// real "is timestamp out of tolerance" check exercises real numbers.
func frozen() time.Time {
	return time.Date(2026, 5, 19, 14, 22, 31, 0, time.UTC)
}

// sign mirrors what the relay's dispatcher writes in the
// X-Atmos-Signature header. Local helper to keep tests independent of
// the dispatcher's package-private state.
func sign(t *testing.T, secret []byte, ts time.Time, body []byte) string {
	t.Helper()
	return webhooks.Sign(secret, ts.Unix(), body)
}

func newTestHandler(sink alertSink) *handler {
	var wg sync.WaitGroup
	return &handler{
		secret:   []byte("test-secret"),
		sink:     sink,
		now:      frozen,
		inflight: &wg,
	}
}

// postWebhook builds a request matching the relay's outbound shape.
func postWebhook(t *testing.T, h *handler, eventType string, p payload, sigTs time.Time) *http.Response {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	sig := sign(t, h.secret, sigTs, body)
	req := httptest.NewRequest(http.MethodPost, "/v1/comail-webhook", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Atmos-Signature", sig)
	req.Header.Set("X-Atmos-Event", eventType)
	req.Header.Set("X-Atmos-Delivery", p.ID)
	rw := httptest.NewRecorder()
	h.receive(rw, req)
	return rw.Result()
}

func TestHealthzReturnsOK(t *testing.T) {
	h := newTestHandler(nil)
	rw := httptest.NewRecorder()
	h.healthz(rw, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rw.Code != http.StatusOK || strings.TrimSpace(rw.Body.String()) != "ok" {
		t.Fatalf("healthz: got code=%d body=%q", rw.Code, rw.Body.String())
	}
}

func TestBridgeMuxServesVersionWithoutWebhookSecret(t *testing.T) {
	mux := newBridgeMux(newTestHandler(nil))
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/version", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"service":"webhook-bridge"`) {
		t.Fatalf("version response: code=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestVerifyHappyPath(t *testing.T) {
	sink := &fakeSink{}
	h := newTestHandler(sink)
	resp := postWebhook(t, h, "message.bounced", payload{
		ID:           "wh_test_1",
		Type:         "message.bounced",
		CreatedAt:    frozen().Format(time.RFC3339),
		MemberDomain: "news.example.com",
		Data: map[string]any{
			"recipient":  "bob@example.com",
			"smtpCode":   float64(550),
			"bounceType": "hard",
			"diagnostic": "550 5.1.1 user unknown",
		},
	}, frozen())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("happy path: want 200, got %d", resp.StatusCode)
	}
	sink.wait(t, 1)
	got := sink.alerts[0]
	if got.Priority != "default" || got.Tags != "email,bounce" {
		t.Errorf("hard bounce alert shape: %+v", got)
	}
	if !strings.Contains(got.Body, "news.example.com") || !strings.Contains(got.Body, "bob@example.com") {
		t.Errorf("hard bounce body missing details: %q", got.Body)
	}
}

func TestVerifyTamperedBodyRejected(t *testing.T) {
	sink := &fakeSink{}
	h := newTestHandler(sink)
	// Sign one body, send a different one.
	good := payload{ID: "wh_test_2", Type: "message.bounced"}
	goodBody, _ := json.Marshal(good)
	sig := sign(t, h.secret, frozen(), goodBody)

	tampered, _ := json.Marshal(payload{ID: "wh_test_2", Type: "message.complained"})
	req := httptest.NewRequest(http.MethodPost, "/v1/comail-webhook", bytes.NewReader(tampered))
	req.Header.Set("X-Atmos-Signature", sig)
	req.Header.Set("X-Atmos-Event", "message.bounced")
	rw := httptest.NewRecorder()
	h.receive(rw, req)

	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("tampered body: want 401, got %d", rw.Code)
	}
	if len(sink.alerts) != 0 {
		t.Errorf("sink fired on tampered body: %+v", sink.alerts)
	}
}

func TestVerifyStaleTimestampRejected(t *testing.T) {
	sink := &fakeSink{}
	h := newTestHandler(sink)
	stale := frozen().Add(-(signatureTolerance + time.Minute))
	resp := postWebhook(t, h, "message.bounced", payload{
		ID:           "wh_test_3",
		Type:         "message.bounced",
		MemberDomain: "news.example.com",
		Data:         map[string]any{"smtpCode": float64(550)},
	}, stale)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale ts: want 401, got %d", resp.StatusCode)
	}
	if len(sink.alerts) != 0 {
		t.Errorf("sink fired on stale ts: %+v", sink.alerts)
	}
}

func TestVerifyMissingSignatureRejected(t *testing.T) {
	sink := &fakeSink{}
	h := newTestHandler(sink)
	body, _ := json.Marshal(payload{ID: "wh_test_4", Type: "message.bounced"})
	req := httptest.NewRequest(http.MethodPost, "/v1/comail-webhook", bytes.NewReader(body))
	req.Header.Set("X-Atmos-Event", "message.bounced")
	rw := httptest.NewRecorder()
	h.receive(rw, req)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("missing sig: want 401, got %d", rw.Code)
	}
}

// route() is pure — exercise the per-event branches directly so the
// signature path doesn't have to be set up for every case. The
// signature path is covered by Test_Verify* above.
func TestRouteDeliveredLogsOnly(t *testing.T) {
	_, fire := route("message.delivered", payload{ID: "x"})
	if fire {
		t.Fatalf("message.delivered should not fire an alert")
	}
}

func TestRouteSoftBounceLogsOnly(t *testing.T) {
	_, fire := route("message.bounced", payload{
		Data: map[string]any{"smtpCode": float64(450)},
	})
	if fire {
		t.Fatalf("soft bounce (smtpCode<500) should not fire")
	}
}

func TestRouteHardBounceFires(t *testing.T) {
	a, fire := route("message.bounced", payload{
		MemberDomain: "news.example.com",
		Data:         map[string]any{"smtpCode": float64(550), "recipient": "x@y"},
	})
	if !fire {
		t.Fatalf("hard bounce should fire")
	}
	if a.Priority != "default" {
		t.Errorf("hard bounce priority: got %q want default", a.Priority)
	}
	if a.Tags != "email,bounce" {
		t.Errorf("hard bounce tags: got %q", a.Tags)
	}
}

func TestRouteComplaintFiresHigh(t *testing.T) {
	a, fire := route("message.complained", payload{
		MemberDomain: "news.example.com",
		Data:         map[string]any{"feedbackType": "abuse", "recipientDomain": "yahoo.com"},
	})
	if !fire {
		t.Fatalf("complaint should fire")
	}
	if a.Priority != "high" {
		t.Errorf("complaint priority: got %q want high", a.Priority)
	}
	if !strings.Contains(a.Tags, "important") {
		t.Errorf("complaint tags should include 'important': %q", a.Tags)
	}
}

func TestRouteUnknownEventDoesNotFire(t *testing.T) {
	_, fire := route("domain.verified", payload{ID: "x"})
	if fire {
		t.Fatalf("unknown event should not fire (forward-compat: relay may add new types)")
	}
}

func TestSMTPCodeAcceptsMultipleNumericForms(t *testing.T) {
	if got := smtpCode(map[string]any{"smtpCode": float64(550)}); got != 550 {
		t.Errorf("float64 form: got %d", got)
	}
	if got := smtpCode(map[string]any{"smtpCode": 421}); got != 421 {
		t.Errorf("int form: got %d", got)
	}
	if got := smtpCode(map[string]any{"smtpCode": json.Number("550")}); got != 550 {
		t.Errorf("json.Number form: got %d", got)
	}
	if got := smtpCode(map[string]any{}); got != 0 {
		t.Errorf("missing key should return 0, got %d", got)
	}
}

func TestNtfyClient_AuthFileMissing(t *testing.T) {
	_, err := newNtfyClient("https://ntfy.example.com/topic", "/nonexistent/ntfy-token")
	if err == nil {
		t.Fatalf("expected error for missing auth file; got nil (alerts would silently drop)")
	}
	if !strings.Contains(err.Error(), "ntfy auth file") {
		t.Errorf("error should name the missing auth file: %v", err)
	}
}

func TestNtfyClient_AuthFileEmpty(t *testing.T) {
	dir := t.TempDir()
	empty := dir + "/ntfy-token"
	if err := os.WriteFile(empty, []byte(""), 0o600); err != nil {
		t.Fatalf("seed empty file: %v", err)
	}
	_, err := newNtfyClient("https://ntfy.example.com/topic", empty)
	if err == nil {
		t.Fatalf("expected error for empty auth file; got nil")
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Errorf("error should call out empty file: %v", err)
	}
}

func TestNtfyClient_AuthFileHappyPath(t *testing.T) {
	dir := t.TempDir()
	tokFile := dir + "/ntfy-token"
	if err := os.WriteFile(tokFile, []byte("super-secret\n"), 0o600); err != nil {
		t.Fatalf("seed token file: %v", err)
	}
	c, err := newNtfyClient("https://ntfy.example.com/topic", tokFile)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if c.token != "super-secret" {
		t.Errorf("trailing newline not stripped: token=%q", c.token)
	}
}

func TestNtfyClient_NoAuthFileStillAllowed(t *testing.T) {
	// authFile=="" is the "no auth on purpose" path (e.g. a topic with
	// public-write access). Must NOT error.
	c, err := newNtfyClient("https://ntfy.example.com/topic", "")
	if err != nil {
		t.Fatalf("no-auth-file should be ok: %v", err)
	}
	if c.token != "" {
		t.Errorf("unexpected token loaded: %q", c.token)
	}
}

// slowSink blocks until released, so the test can assert that
// inflight.Wait() picks up the Post in progress and that closing the
// release channel unblocks the drain.
type slowSink struct {
	posted  chan struct{}
	release chan struct{}
}

func (s *slowSink) Post(ctx context.Context, _ alert) error {
	close(s.posted)
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Acknowledged alert posts must remain tracked until they finish so shutdown
// can wait for them after HTTP handlers return.
func TestHandlerInflightTracksAndDrains(t *testing.T) {
	sink := &slowSink{posted: make(chan struct{}), release: make(chan struct{})}
	h := newTestHandler(sink)

	resp := postWebhook(t, h, "message.bounced", payload{
		ID:           "wh_inflight_1",
		Type:         "message.bounced",
		MemberDomain: "news.example.com",
		Data:         map[string]any{"smtpCode": float64(550), "recipient": "bob@x"},
	}, frozen())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("handler: want 200, got %d", resp.StatusCode)
	}

	// Wait until the sink confirms Post started — at that point the
	// inflight WaitGroup is in the +1 state.
	select {
	case <-sink.posted:
	case <-time.After(2 * time.Second):
		t.Fatal("sink Post did not start in time")
	}

	// inflight.Wait() must be blocking; assert via a non-blocking probe.
	drained := make(chan struct{})
	go func() { h.inflight.Wait(); close(drained) }()
	select {
	case <-drained:
		t.Fatal("inflight.Wait() returned while a Post was still in progress (drain would lose alerts on SIGTERM)")
	case <-time.After(50 * time.Millisecond):
	}

	// Release the Post and verify the drain completes.
	close(sink.release)
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("inflight.Wait() never returned after Post finished")
	}
}
