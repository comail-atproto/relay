// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"sync"
	"time"
)

// rateLimiter provides a rolling request budget per key. A mutex protects
// admission and expiry pruning. Stale buckets are removed on every attempt;
// there is no fixed cap on the number of active keys.
type rateLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	buckets map[string][]time.Time
}

// newRateLimiter uses time.Now when clock is nil.
func newRateLimiter(limit int, window time.Duration, clock func() time.Time) *rateLimiter {
	if clock == nil {
		clock = time.Now
	}
	return &rateLimiter{
		limit:   limit,
		window:  window,
		now:     clock,
		buckets: make(map[string][]time.Time),
	}
}

// Allow records admitted requests. Rejections do not extend the window.
// A timestamp exactly at the cutoff remains in the window.
func (r *rateLimiter) Allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	cutoff := now.Add(-r.window)

	// Remove keys whose newest request has expired.
	for k, stamps := range r.buckets {
		if len(stamps) == 0 || stamps[len(stamps)-1].Before(cutoff) {
			delete(r.buckets, k)
		}
	}

	stamps := r.buckets[key]
	kept := stamps[:0]
	for _, t := range stamps {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}

	if len(kept) >= r.limit {
		r.buckets[key] = kept
		return false
	}

	r.buckets[key] = append(kept, now)
	return true
}

// RetryAfter returns zero when the key has room, otherwise the oldest
// request's remaining lifetime with a minimum of one second. The HTTP
// handler rounds this duration up for the Retry-After header.
func (r *rateLimiter) RetryAfter(key string) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	cutoff := now.Add(-r.window)

	stamps := r.buckets[key]
	in := 0
	var oldestInWindow time.Time
	for _, t := range stamps {
		if !t.Before(cutoff) {
			if in == 0 {
				oldestInWindow = t
			}
			in++
		}
	}
	if in < r.limit {
		return 0
	}
	wait := oldestInWindow.Add(r.window).Sub(now)
	if wait < time.Second {
		wait = time.Second
	}
	return wait
}
