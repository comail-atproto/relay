// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"
)

// TestOverrideWriteLimiter_Allow exercises the rate-limit boundary
// deterministically via an injected clock — no wall-clock sleeps (those
// flaked under CI load). This is the authoritative coverage of the
// min-interval gate; the HTTP handlers just call allow() and 429 on false.
func TestOverrideWriteLimiter_Allow(t *testing.T) {
	base := time.Unix(1_000_000, 0)
	cur := base
	lim := &overrideWriteLimiter{clock: func() time.Time { return cur }}

	if !lim.allow() {
		t.Fatal("first call should be allowed")
	}
	// Same instant -> within the interval -> blocked.
	if lim.allow() {
		t.Error("immediate second call should be blocked")
	}
	// Just under the interval -> still blocked.
	cur = base.Add(minOverrideWriteInterval - time.Nanosecond)
	if lim.allow() {
		t.Error("just-under-interval call should be blocked")
	}
	// At the interval boundary (measured from the last ALLOWED call) -> allowed.
	cur = base.Add(minOverrideWriteInterval)
	if !lim.allow() {
		t.Error("call at the interval boundary should be allowed")
	}
	// A blocked call must not advance `last`: the next interval is measured
	// from the last allowed call, not the last attempt.
	cur = base.Add(minOverrideWriteInterval + 1)
	if lim.allow() {
		t.Error("call immediately after an allowed one should be blocked")
	}
}
