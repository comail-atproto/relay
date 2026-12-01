// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"sync"
	"time"
)

// AuthFailureThrottle is a per-source-IP sliding-window throttle for SMTP
// AUTH failures. It exists to blunt online password/API-key guessing against
// the submission listener: once a single IP accumulates more than `limit`
// failed AUTH attempts inside `window`, further attempts from that IP are
// temp-failed (4xx) until enough failures age out of the window.
//
// Design notes:
//   - Only FAILURES are recorded. A successful AUTH does not consume budget,
//     and (via Reset) clears the IP's failure history so a legitimate client
//     that fat-fingered its key a few times isn't punished once it succeeds.
//   - Throttled attempts are NOT recorded (we don't count a refusal as more
//     "proof of guessing"), which keeps the window draining predictably: after
//     the oldest in-window failure ages out, the IP gets a fresh slot.
//   - The map is pruned opportunistically on every call, so a spray of
//     one-shot attacker IPs can't grow it without bound.
//
// This mirrors the sliding-window shape of internal/admin's rateLimiter, kept
// package-local here so the relay package takes no admin dependency and so the
// key (remote IP) and "failures only" semantics stay specific to the AUTH path.
//
// A nil *AuthFailureThrottle is a no-op for every method, so callers can hold
// an always-non-nil field and skip nil checks at the call site only when they
// constructed one; the nil-safety is belt-and-braces for tests.
type AuthFailureThrottle struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	buckets map[string][]time.Time
}

// NewAuthFailureThrottle builds a throttle permitting at most `limit` AUTH
// failures per source IP within a rolling `window` before further attempts are
// refused. limit <= 0 disables throttling (returns nil — callers treat nil as
// "always allowed"). clock is injectable for tests; nil uses time.Now.
func NewAuthFailureThrottle(limit int, window time.Duration, clock func() time.Time) *AuthFailureThrottle {
	if limit <= 0 {
		return nil
	}
	if window <= 0 {
		window = time.Minute
	}
	if clock == nil {
		clock = time.Now
	}
	return &AuthFailureThrottle{
		limit:   limit,
		window:  window,
		now:     clock,
		buckets: make(map[string][]time.Time),
	}
}

// Allowed reports whether an AUTH attempt from ip should be permitted to
// proceed. It does NOT record anything — call RecordFailure after the attempt
// resolves to a failure. The empty IP (tests, unix sockets) is always allowed.
func (t *AuthFailureThrottle) Allowed(ip string) bool {
	if t == nil || ip == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	cutoff := now.Add(-t.window)
	t.pruneLocked(cutoff)

	return t.inWindowLocked(ip, cutoff) < t.limit
}

// RecordFailure records one AUTH failure for ip. Once the in-window failure
// count reaches the limit, subsequent Allowed(ip) calls return false until
// failures age out. Empty IP is ignored.
func (t *AuthFailureThrottle) RecordFailure(ip string) {
	if t == nil || ip == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	cutoff := now.Add(-t.window)
	t.pruneLocked(cutoff)

	// Trim the target bucket to in-window entries, then append this failure.
	stamps := t.buckets[ip]
	kept := stamps[:0]
	for _, ts := range stamps {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	t.buckets[ip] = append(kept, now)
}

// Reset clears an IP's failure history. Called on a successful AUTH so a
// client that authenticates correctly isn't held back by earlier typos.
func (t *AuthFailureThrottle) Reset(ip string) {
	if t == nil || ip == "" {
		return
	}
	t.mu.Lock()
	delete(t.buckets, ip)
	t.mu.Unlock()
}

// inWindowLocked counts ip's failures that are still inside the window. Caller
// holds t.mu.
func (t *AuthFailureThrottle) inWindowLocked(ip string, cutoff time.Time) int {
	n := 0
	for _, ts := range t.buckets[ip] {
		if !ts.Before(cutoff) {
			n++
		}
	}
	return n
}

// pruneLocked drops buckets whose most recent failure predates cutoff. Caller
// holds t.mu. Cheap in steady state (tens to hundreds of IPs) and keeps the
// map bounded under churn from unique scanning sources.
func (t *AuthFailureThrottle) pruneLocked(cutoff time.Time) {
	for ip, stamps := range t.buckets {
		if len(stamps) == 0 || stamps[len(stamps)-1].Before(cutoff) {
			delete(t.buckets, ip)
		}
	}
}

// size returns the number of tracked IPs. Test-only.
func (t *AuthFailureThrottle) size() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.buckets)
}
