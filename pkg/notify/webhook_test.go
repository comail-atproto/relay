// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewSender_NilForEmptyURL(t *testing.T) {
	s := NewSender("", "")
	if s != nil {
		t.Errorf("NewSender(\"\") = %v, want nil", s)
	}
}

func TestSender_NilIsSafeToCall(t *testing.T) {
	var s *Sender
	if err := s.Send(context.Background(), Event{}); err != nil {
		t.Errorf("nil sender Send returned error: %v", err)
	}
	s.Fire(Event{}) // must not panic
}

func TestSender_SendPostsJSON(t *testing.T) {
	var gotBody []byte
	var gotCT string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, "")
	err := s.Send(context.Background(), Event{
		Kind:         KindMemberPending,
		MemberDID:    "did:plc:abc",
		MemberDomain: "example.com",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !strings.HasPrefix(gotCT, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", gotCT)
	}
	var ev Event
	if err := json.Unmarshal(gotBody, &ev); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ev.Kind != KindMemberPending || ev.MemberDID != "did:plc:abc" {
		t.Errorf("unmarshaled event = %+v", ev)
	}
	if ev.Timestamp == "" {
		t.Error("Timestamp should auto-populate when caller leaves it empty")
	}
}

func TestSender_HMACSignatureWhenSecretSet(t *testing.T) {
	secret := "test-secret-goes-here"
	var gotSig string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Atmos-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, secret)
	err := s.Send(context.Background(), Event{Kind: KindMemberApproved, MemberDID: "did:plc:xyz"})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	// Stripe-style: t=<unix>,v1=<hex> where HMAC covers "<ts>.<body>".
	// See notify.VerifySignature for the end-to-end check; here we pin
	// the on-the-wire format so receivers can rely on it.
	if err := VerifySignature(gotBody, gotSig, secret, time.Minute); err != nil {
		t.Fatalf("VerifySignature against captured signature: %v (sig=%q)", err, gotSig)
	}
	if !strings.HasPrefix(gotSig, "t=") {
		t.Fatalf("signature should start with t=, got %q", gotSig)
	}
	if !strings.Contains(gotSig, ",v1=") {
		t.Fatalf("signature should contain ,v1=, got %q", gotSig)
	}
}

func TestSender_NoSignatureHeaderWhenSecretEmpty(t *testing.T) {
	var gotSig string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Atmos-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, "")
	_ = s.Send(context.Background(), Event{Kind: KindMemberPending})
	if gotSig != "" {
		t.Errorf("X-Atmos-Signature = %q, want empty when no secret configured", gotSig)
	}
}

func TestSender_5xxReturnsError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, "")
	err := s.Send(context.Background(), Event{Kind: KindMemberPending})
	if err == nil {
		t.Error("expected error on 5xx response")
	}
}

func TestSender_FireBoundedConcurrency(t *testing.T) {
	const cap = WebhookSemaphoreCap
	const burst = 200

	// Slow handler — blocks long enough that all burst events arrive
	// while earlier ones are still in flight. Without a cap, all 200
	// goroutines would be running concurrently.
	release := make(chan struct{})
	var serverSeen atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverSeen.Add(1)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	defer close(release)

	s := NewSender(ts.URL, "")
	for i := 0; i < burst; i++ {
		s.Fire(Event{Kind: KindMemberPending, MemberDID: "did:plc:test"})
	}

	// Give the semaphore time to fill up. We expect in-flight to climb
	// to exactly cap and stop. Sample a few times to catch the steady
	// state.
	deadline := time.Now().Add(2 * time.Second)
	var peak int64
	for time.Now().Before(deadline) {
		if c := s.inFlight(); c > peak {
			peak = c
		}
		if peak >= int64(cap) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if peak > int64(cap) {
		t.Errorf("in-flight peak = %d, exceeded cap %d", peak, cap)
	}
	if peak < int64(cap) {
		// We fired 200, cap is 10, the slow handler holds them all —
		// peak should saturate at cap. If it doesn't, the semaphore
		// either isn't engaging or the test isn't applying enough
		// pressure.
		t.Errorf("in-flight peak = %d, expected to saturate at cap %d", peak, cap)
	}
}

// TestSender_FireDropsOnOverflow asserts that when the semaphore is
// full, Fire drops the event rather than blocking the caller. The
// admin handlers that call Fire must never wait on a saturated
// webhook — that defeats the purpose of fire-and-forget.
func TestSender_FireDropsOnOverflow(t *testing.T) {
	const cap = WebhookSemaphoreCap
	const burst = cap + 50

	release := make(chan struct{})
	var serverSeen atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverSeen.Add(1)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, "")
	dropsBefore := s.dropped()

	start := time.Now()
	for i := 0; i < burst; i++ {
		s.Fire(Event{Kind: KindMemberPending})
	}
	elapsed := time.Since(start)

	// All burst calls must return promptly — Fire is fire-and-forget,
	// so even with the semaphore full, the loop should finish in
	// milliseconds, not seconds.
	if elapsed > 500*time.Millisecond {
		t.Errorf("Fire burst took %v; expected <500ms (Fire should never block)", elapsed)
	}

	// Wait for the semaphore to fill (slow handler keeps it full).
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && s.inFlight() < int64(cap) {
		time.Sleep(5 * time.Millisecond)
	}

	dropsAfter := s.dropped()
	gotDrops := dropsAfter - dropsBefore
	// We fired (cap + 50). Roughly cap should be in flight; the
	// remaining ~50 should be dropped. Allow some slop because a
	// scheduler hiccup could let an extra slot turn over, but the
	// magnitude must be in the right ballpark.
	if gotDrops < int64(burst-cap-5) {
		t.Errorf("drops = %d, expected ~%d", gotDrops, burst-cap)
	}

	close(release)
}

func TestSender_FireIsAsync(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wg.Done()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := NewSender(ts.URL, "")
	s.Fire(Event{Kind: KindMemberPending})

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Fire didn't complete HTTP call within 5s")
	}
}

// panicRoundTripper panics on every RoundTrip. Used to inject a
// programmer-error-class failure inside the Fire goroutine so the test
// can verify the deferred recover catches it instead of taking down
// the entire process.
type panicRoundTripper struct{}

func (panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	panic("simulated panic inside webhook transport")
}

func TestSender_FireSurvivesPanicInTransport(t *testing.T) {
	s := NewSender("http://example.invalid/", "")
	if s == nil {
		t.Fatal("NewSender returned nil")
	}
	// Swap in a panicking transport. Same-package test so direct field
	// access is fine — this is a unit test, not a public API contract.
	s.client = &http.Client{Transport: panicRoundTripper{}, Timeout: 5 * time.Second}

	// Track inFlight so we can wait for the goroutine to exit.
	s.Fire(Event{Kind: KindMemberPending, MemberDID: "did:plc:test"})

	// The panic must be recovered and the goroutine must drain so
	// inFlightCount returns to zero. If recover is missing, the test
	// process crashes before this loop completes.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.inFlight() == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.inFlight(); got != 0 {
		t.Fatalf("inFlight = %d after panic; expected goroutine to have exited", got)
	}

	// Process is still alive — fire a second event and confirm the
	// semaphore slot was released (otherwise this would also pile up).
	s.Fire(Event{Kind: KindMemberApproved, MemberDID: "did:plc:test2"})
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if s.inFlight() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}
