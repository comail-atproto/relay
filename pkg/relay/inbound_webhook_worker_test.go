// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestInboundWebhookBackoffSchedule(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{1, 1 * time.Minute},
		{2, 5 * time.Minute},
		{3, 30 * time.Minute},
		{4, 2 * time.Hour},
		{5, 6 * time.Hour},
		{6, 6 * time.Hour},
		{7, 6 * time.Hour},
		{8, 6 * time.Hour},
		{99, 6 * time.Hour},
		{0, 1 * time.Minute},
		{-1, 1 * time.Minute},
	}
	for _, tc := range cases {
		if got := inboundWebhookBackoff(tc.attempts); got != tc.want {
			t.Errorf("inboundWebhookBackoff(%d) = %v, want %v", tc.attempts, got, tc.want)
		}
	}
}

// testHTTPClient returns an *http.Client that bypasses the SSRF guard
// (so httptest.NewServer, which binds 127.0.0.1, is reachable) and does
// not follow redirects (matching the production worker posture).
func testHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type inboundWebhookWorkerTestEnv struct {
	t        *testing.T
	store    *relaystore.Store
	worker   *InboundWebhookWorker
	calls    int64
	server   *httptest.Server
	handler  func(w http.ResponseWriter, r *http.Request)
	endpoint *relaystore.InboundWebhookEndpoint
}

func newInboundWebhookWorkerTestEnv(t *testing.T) *inboundWebhookWorkerTestEnv {
	t.Helper()
	st, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	env := &inboundWebhookWorkerTestEnv{t: t, store: st}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&env.calls, 1)
		if env.handler != nil {
			env.handler(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(env.server.Close)

	// Create a default endpoint pointing at the test server.
	epID, _, err := st.CreateInboundWebhookEndpoint(ctx2(t), &relaystore.InboundWebhookEndpoint{
		OwnerDID:    "did:plc:owner",
		URL:         env.server.URL,
		PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	env.endpoint, err = st.GetInboundWebhookEndpoint(ctx2(t), epID, "did:plc:owner")
	if err != nil {
		t.Fatalf("GetInboundWebhookEndpoint: %v", err)
	}

	// Use real time.Now.UTC so deliveries enqueued with the store's
	// default NextAttemptAt (= time.Now.UTC) are immediately due. Tests
	// that need deterministic time override env.worker.now after
	// construction.
	env.worker = NewInboundWebhookWorker(InboundWebhookWorkerConfig{
		Store:          st,
		Tick:           50 * time.Millisecond,
		PerCallTimeout: 5 * time.Second,
		Now:            func() time.Time { return time.Now().UTC() },
		HTTPClient:     testHTTPClient(5 * time.Second),
	})
	return env
}

func ctx2(t *testing.T) context.Context {
	t.Helper()
	return context.Background()
}

// captureRequest stores the last request received by the test server.
type capturedRequest struct {
	headers http.Header
	body    []byte
	method  string
	path    string
}

func newCaptureServer(t *testing.T, status int, cap *capturedRequest) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cap != nil {
			cap.method = r.Method
			cap.path = r.URL.Path
			cap.headers = r.Header.Clone()
			cap.body, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestInboundWebhookWorker_RawMode(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	var cap capturedRequest
	env.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.method = r.Method
		cap.path = r.URL.Path
		cap.headers = r.Header.Clone()
		cap.body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})

	payload := []byte("From: alice@example.com\r\nSubject: Test\r\n\r\nHello world\r\n")
	_, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID:   env.endpoint.ID,
		Payload:      payload,
		EnvelopeFrom: "alice@example.com",
		EnvelopeTo:   "bob@comail.email",
		AliasID:      42,
		AuthResults:  "mx.google.com; spf=pass",
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	processed, errs := env.worker.drainOnce(ctx)
	if processed != 1 || errs != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0", processed, errs)
	}

	// Body matches the raw payload.
	if !bytes.Equal(cap.body, payload) {
		t.Errorf("body mismatch: got %q, want %q", cap.body, payload)
	}

	// Content-Type is message/rfc822.
	if ct := cap.headers.Get("Content-Type"); ct != "message/rfc822" {
		t.Errorf("Content-Type = %q, want message/rfc822", ct)
	}

	// Required Comail headers.
	if v := cap.headers.Get("X-Comail-Envelope-From"); v != "alice@example.com" {
		t.Errorf("X-Comail-Envelope-From = %q, want alice@example.com", v)
	}
	if v := cap.headers.Get("X-Comail-Envelope-To"); v != "bob@comail.email" {
		t.Errorf("X-Comail-Envelope-To = %q, want bob@comail.email", v)
	}
	if v := cap.headers.Get("X-Comail-Alias"); v != "42" {
		t.Errorf("X-Comail-Alias = %q, want 42", v)
	}
	if v := cap.headers.Get("X-Comail-Auth-Results"); v != "mx.google.com; spf=pass" {
		t.Errorf("X-Comail-Auth-Results = %q, want spf=pass", v)
	}
	if v := cap.headers.Get("X-Comail-Timestamp"); v == "" {
		t.Error("X-Comail-Timestamp must be set")
	}

	// HMAC signature verifies: hex(HMAC-SHA256(secret, ts + "." + body)).
	sigHex := cap.headers.Get("X-Comail-Signature")
	tsStr := cap.headers.Get("X-Comail-Timestamp")
	if sigHex == "" || tsStr == "" {
		t.Fatal("signature or timestamp header missing")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		t.Fatalf("parse timestamp: %v", err)
	}
	mac := hmac.New(sha256.New, []byte(env.endpoint.HMACSecret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(payload)
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sigHex), []byte(wantSig)) {
		t.Errorf("X-Comail-Signature = %q, want %q", sigHex, wantSig)
	}

	// Delivery is marked delivered.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, env.worker.now().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 0 {
		t.Errorf("queue not drained: %d rows remain", len(due))
	}
}

func TestInboundWebhookWorker_FormMode(t *testing.T) {
	st, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	var cap capturedRequest
	srv := newCaptureServer(t, http.StatusOK, &cap)

	// Create a FORM-mode endpoint with static headers.
	epID, _, err := st.CreateInboundWebhookEndpoint(context.Background(), &relaystore.InboundWebhookEndpoint{
		OwnerDID:      "did:plc:owner",
		URL:           srv.URL,
		PayloadMode:   relaystore.InboundPayloadModeForm,
		StaticHeaders: map[string]string{"Api-Key": "secret-key-value"},
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}

	worker := NewInboundWebhookWorker(InboundWebhookWorkerConfig{
		Store:          st,
		Tick:           50 * time.Millisecond,
		PerCallTimeout: 5 * time.Second,
		Now:            func() time.Time { return time.Now().UTC() },
		HTTPClient:     testHTTPClient(5 * time.Second),
	})

	payload := []byte("From: alice@example.com\r\nSubject: Test\r\n\r\nHello\r\n")
	_, err = st.EnqueueInboundWebhookDelivery(context.Background(), &relaystore.InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    payload,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	processed, errs := worker.drainOnce(context.Background())
	if processed != 1 || errs != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0", processed, errs)
	}

	// Content-Type is form-urlencoded.
	if ct := cap.headers.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", ct)
	}

	// Body parses as a form; email field matches the raw payload.
	parsed, err := url.ParseQuery(string(cap.body))
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	if got := parsed.Get("email"); got != string(payload) {
		t.Errorf("email field = %q, want %q", got, string(payload))
	}

	// Static header is present.
	if v := cap.headers.Get("Api-Key"); v != "secret-key-value" {
		t.Errorf("Api-Key = %q, want secret-key-value", v)
	}
}

func TestInboundWebhookWorker_RetryOn500(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	status500 := int32(1)
	env.handler = func(w http.ResponseWriter, _ *http.Request) {
		if atomic.LoadInt32(&status500) == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}

	_, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Pin the time AFTER enqueue so drainOnce uses a deterministic now.
	pinned := time.Now().UTC()
	env.worker.now = func() time.Time { return pinned }

	processed, errs := env.worker.drainOnce(ctx)
	if processed != 1 || errs != 1 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/1", processed, errs)
	}

	// Row should NOT be due yet (backoff = 1 minute).
	due, err := env.store.DueInboundWebhookDeliveries(ctx, pinned, 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("row should not be due yet, got %d", len(due))
	}

	// After 1 minute backoff, row is due again.
	due, err = env.store.DueInboundWebhookDeliveries(ctx, pinned.Add(1*time.Minute+time.Second), 10)
	if err != nil {
		t.Fatalf("Due future: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 row due after 1m backoff, got %d", len(due))
	}
	if due[0].Attempts != 1 {
		t.Errorf("attempts = %d, want 1", due[0].Attempts)
	}
}

func TestInboundWebhookWorker_DeadLetterAfterMax(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	env.handler = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "always fail", http.StatusInternalServerError)
	}

	// Enqueue + manually bump attempts to MaxInboundWebhookAttempts-1
	// so the next failure triggers dead-letter.
	dID, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	pinned := time.Now().UTC()
	env.worker.now = func() time.Time { return pinned }

	for i := 0; i < relaystore.MaxInboundWebhookAttempts-1; i++ {
		if err := env.store.RescheduleInboundWebhookDelivery(ctx, dID, pinned); err != nil {
			t.Fatalf("Reschedule %d: %v", i, err)
		}
	}

	// Wire counters.
	var deadLetterCount int64
	env.worker.deadLetterCounter = counterInc(func() { atomic.AddInt64(&deadLetterCount, 1) })

	// Drain — the next failure should dead-letter.
	processed, _ := env.worker.drainOnce(ctx)
	if processed != 1 {
		t.Fatalf("drainOnce: processed=%d want 1", processed)
	}
	if atomic.LoadInt64(&deadLetterCount) != 1 {
		t.Errorf("dead_letter counter = %d, want 1", atomic.LoadInt64(&deadLetterCount))
	}

	// Row should be dead-lettered, not queued.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, pinned.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 0 {
		t.Errorf("dead-lettered row should not be due, got %d", len(due))
	}
}

func TestInboundWebhookWorker_2xxMarksDelivered(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	// Default handler returns 200.
	_, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	var deliveredCount int64
	env.worker.deliveredCounter = counterInc(func() { atomic.AddInt64(&deliveredCount, 1) })

	processed, errs := env.worker.drainOnce(ctx)
	if processed != 1 || errs != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0", processed, errs)
	}
	if atomic.LoadInt64(&deliveredCount) != 1 {
		t.Errorf("delivered counter = %d, want 1", atomic.LoadInt64(&deliveredCount))
	}

	// Queue is drained.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, env.worker.now().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 0 {
		t.Errorf("queue not drained: %d rows", len(due))
	}
}

func TestInboundWebhookWorker_SSRFBlocksPrivateIP(t *testing.T) {
	st, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	// Create an endpoint pointing at a private IP. The ssrfguard
	// client (no AllowPrivateNet) must reject this at dial time.
	epID, _, err := st.CreateInboundWebhookEndpoint(context.Background(), &relaystore.InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "http://127.0.0.1:1/webhook", // loopback — SSRF guard rejects
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	_, err = st.EnqueueInboundWebhookDelivery(context.Background(), &relaystore.InboundWebhookDelivery{
		EndpointID: epID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Use the REAL ssrfguard client (no AllowPrivateNet, no injected client).
	worker := NewInboundWebhookWorker(InboundWebhookWorkerConfig{
		Store:          st,
		Tick:           50 * time.Millisecond,
		PerCallTimeout: 2 * time.Second,
		Now:            func() time.Time { return time.Now().UTC() },
	})

	processed, errs := worker.drainOnce(context.Background())
	if processed != 1 {
		t.Fatalf("drainOnce: processed=%d want 1", processed)
	}
	if errs != 1 {
		t.Errorf("errs = %d want 1 (SSRF rejection is a failure)", errs)
	}

	// Row should be retried (rescheduled), not delivered.
	due, err := st.DueInboundWebhookDeliveries(context.Background(), time.Now().UTC().Add(2*time.Minute), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 retried row, got %d", len(due))
	}
	if due[0].Attempts != 1 {
		t.Errorf("attempts = %d, want 1", due[0].Attempts)
	}
}

func TestInboundWebhookWorker_SSRFBlocksRedirectToInternal(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	// Server returns a redirect to an internal URL. The worker must
	// NOT follow the redirect (CheckRedirect returns ErrUseLastResponse),
	// so the POST "succeeds" at the HTTP level with a 302 but is
	// treated as a non-2xx failure → retry.
	redirectTarget := "http://127.0.0.1:1/secret-metadata"
	env.handler = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget, http.StatusFound)
	}

	_, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	processed, errs := env.worker.drainOnce(ctx)
	if processed != 1 {
		t.Fatalf("drainOnce: processed=%d want 1", processed)
	}
	if errs != 1 {
		t.Errorf("errs = %d want 1 (302 is non-2xx → retry)", errs)
	}

	// Only 1 call to the original server — the redirect was not followed.
	if got := atomic.LoadInt64(&env.calls); got != 1 {
		t.Errorf("server calls = %d, want 1 (redirect not followed)", got)
	}

	// Row is retried, not delivered.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, env.worker.now().Add(2*time.Minute), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 retried row, got %d", len(due))
	}
	if due[0].Attempts != 1 {
		t.Errorf("attempts = %d, want 1", due[0].Attempts)
	}
}

func TestInboundWebhookWorker_PurgeRemovesOldTerminal(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	// Enqueue + deliver one row.
	dID, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("delivered"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if err := env.store.MarkInboundWebhookDelivered(ctx, dID); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}

	// Enqueue + dead-letter another.
	dlID, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("dead"),
	})
	if err != nil {
		t.Fatalf("Enqueue dead: %v", err)
	}
	if err := env.store.MarkInboundWebhookDeadLetter(ctx, dlID); err != nil {
		t.Fatalf("MarkDeadLetter: %v", err)
	}

	// Enqueue a queued row that must NOT be purged.
	_, err = env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("queued"),
	})
	if err != nil {
		t.Fatalf("Enqueue queued: %v", err)
	}

	// Move the worker clock 8 days PAST the rows' created_at (the 7d purge
	// window). The rows' created_at is the real time.Now() at enqueue above, so
	// `future` must be relative to now — a hardcoded absolute date turns this into
	// a time-bomb (once wall-clock passes it, created_at is no longer inside the
	// purge window and the terminal rows survive; see the 2026-07-16T12:00Z
	// incident that failed every PR's CI). 8 days ahead ⇒ the cutoff (future-7d)
	// is 1 day after created_at, so the terminal rows are purged.
	future := time.Now().UTC().Add(8 * 24 * time.Hour)
	env.worker.now = func() time.Time { return future }

	env.worker.purgeOnce(ctx)

	// Queued row still exists.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, future.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 1 {
		t.Errorf("queued row missing after purge; got %d rows", len(due))
	}
}

func TestInboundWebhookWorker_ResponseCapEnforced(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	// Server returns a 2xx with >1 MiB body. The worker should
	// discard the excess without error and still mark delivered.
	env.handler = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Write 2 MiB — well past the 1 MiB cap.
		chunk := bytes.Repeat([]byte("x"), 4096)
		for i := 0; i < 512; i++ {
			w.Write(chunk)
		}
	}

	_, err := env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("test"),
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	processed, errs := env.worker.drainOnce(ctx)
	if processed != 1 || errs != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0 (large response discarded)", processed, errs)
	}

	// Delivery is marked delivered despite the large response body.
	due, err := env.store.DueInboundWebhookDeliveries(ctx, env.worker.now().Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 0 {
		t.Errorf("queue not drained: %d rows", len(due))
	}
}

func TestInboundWebhookWorker_RefreshMetrics(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	ctx := context.Background()

	gotDepth := -1.0
	gotAge := -1.0
	env.worker.SetMetrics(
		gaugeSetter(func(v float64) { gotDepth = v }),
		gaugeSetter(func(v float64) { gotAge = v }),
		nil, nil, nil,
	)

	// Empty queue → 0/0.
	env.worker.refreshMetrics(ctx)
	if gotDepth != 0 {
		t.Errorf("empty depth: want 0, got %v", gotDepth)
	}
	if gotAge != 0 {
		t.Errorf("empty age: want 0, got %v", gotAge)
	}

	// Enqueue two deliveries.
	_, _ = env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("a"),
	})
	_, _ = env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: env.endpoint.ID,
		Payload:    []byte("b"),
	})

	env.worker.refreshMetrics(ctx)
	if gotDepth != 2 {
		t.Errorf("depth: want 2, got %v", gotDepth)
	}
	if gotAge < 0 {
		t.Errorf("age: want >=0, got %v", gotAge)
	}
}

// counterInc adapts a func() to the CounterInc interface for tests.
type counterInc func()

func (c counterInc) Inc() { c() }
