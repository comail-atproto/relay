// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// TestSelfStatus_TimingEqualized compares median response times to detect
// a missing bcrypt comparison on the unknown-DID path.
func TestSelfStatus_TimingEqualized(t *testing.T) {
	if testing.Short() {
		t.Skip("timing-sensitive test; skipped in -short mode")
	}
	api, store := testAdminAPI(t)
	// Disable throttling so repeated failures exercise bcrypt rather than a
	// fast 429. Throttle behavior has separate tests.
	api.authThrottle = nil
	knownDID := "did:plc:timingaaaaaaaaaaaaaaaaaa"
	enrollWithAPIKey(t, store, knownDID, "timing.example.com")

	missingDID := "did:plc:timingbbbbbbbbbbbbbbbbbb"

	const iters = 12

	times := func(req func() *http.Request) time.Duration {
		samples := make([]time.Duration, 0, iters)
		// Warm up before measuring response times.
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req())
		for i := 0; i < iters; i++ {
			w := httptest.NewRecorder()
			r := req()
			start := time.Now()
			api.ServeHTTP(w, r)
			samples = append(samples, time.Since(start))
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		return samples[len(samples)/2]
	}

	badKeyMedian := times(func() *http.Request {
		return selfStatusReq(knownDID, "deliberately-wrong-key-for-timing-test")
	})
	notFoundMedian := times(func() *http.Request {
		return selfStatusReq(missingDID, "deliberately-wrong-key-for-timing-test")
	})

	// The 40% threshold allows scheduler variance while detecting a missing
	// bcrypt comparison.
	minRatio := 0.40
	got := float64(notFoundMedian) / float64(badKeyMedian)
	if got < minRatio {
		t.Fatalf("timing oracle regression: not-found median=%v bad-key median=%v ratio=%.3f want >=%.2f",
			notFoundMedian, badKeyMedian, got, minRatio)
	}
	t.Logf("not-found median=%v bad-key median=%v ratio=%.3f (>= %.2f)", notFoundMedian, badKeyMedian, got, minRatio)
}

type capturedSend struct {
	lastEnvelope relay.OpMailEnvelope
	lastData     []byte
}

func (c *capturedSend) send(_ relay.OpMailContext, env relay.OpMailEnvelope, data []byte) error {
	c.lastEnvelope = env
	// Copy — the mailer may reuse its buffer.
	c.lastData = append([]byte(nil), data...)
	return nil
}

func TestRateLimiter_ResetsAfterWindow(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rl := newRateLimiter(3, time.Hour, clock)

	for i := 0; i < 3; i++ {
		if !rl.Allow("10.0.0.1") {
			t.Fatalf("request %d within limit unexpectedly blocked", i+1)
		}
	}
	if rl.Allow("10.0.0.1") {
		t.Fatal("4th request within window should be blocked")
	}

	now = now.Add(time.Hour + time.Second)
	if !rl.Allow("10.0.0.1") {
		t.Fatal("request after window expiry should be allowed")
	}
}

// TestRateLimiter_PrunesStaleEntries checks that the next admission removes
// expired keys. It does not impose a cap on active keys.
func TestRateLimiter_PrunesStaleEntries(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rl := newRateLimiter(5, time.Hour, clock)

	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i)
		rl.Allow(ip)
	}
	if got := rl.size(); got != 20 {
		t.Fatalf("expected 20 buckets seeded, got %d", got)
	}

	now = now.Add(2 * time.Hour)
	rl.Allow("10.0.0.99")
	if got := rl.size(); got > 1 {
		t.Fatalf("expected stale entries pruned, still have %d buckets", got)
	}
}

func (r *rateLimiter) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buckets)
}
