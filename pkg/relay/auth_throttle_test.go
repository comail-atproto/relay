// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

// Reuses the package-local fakeClock (memberhash_cache_test.go), which
// exposes Now()/Advance() and is concurrency-safe.

func TestAuthFailureThrottle_AllowsUntilLimit(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthFailureThrottle(3, time.Minute, clk.Now)

	ip := "203.0.113.7"
	for i := 0; i < 3; i++ {
		if !th.Allowed(ip) {
			t.Fatalf("attempt %d should be allowed (under limit)", i+1)
		}
		th.RecordFailure(ip)
	}
	// 3 failures recorded; the 4th attempt must be refused.
	if th.Allowed(ip) {
		t.Fatalf("attempt after %d failures should be throttled", 3)
	}
}

func TestAuthFailureThrottle_WindowDrains(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthFailureThrottle(2, time.Minute, clk.Now)

	ip := "203.0.113.8"
	th.RecordFailure(ip)
	th.RecordFailure(ip)
	if th.Allowed(ip) {
		t.Fatal("should be throttled after hitting limit")
	}
	// Advance past the window — old failures age out and the IP is allowed.
	clk.Advance(time.Minute + time.Second)
	if !th.Allowed(ip) {
		t.Fatal("should be allowed again after window drains")
	}
}

func TestAuthFailureThrottle_ResetClearsHistory(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthFailureThrottle(2, time.Minute, clk.Now)

	ip := "203.0.113.9"
	th.RecordFailure(ip)
	th.RecordFailure(ip)
	if th.Allowed(ip) {
		t.Fatal("should be throttled before reset")
	}
	th.Reset(ip)
	if !th.Allowed(ip) {
		t.Fatal("should be allowed immediately after a successful AUTH reset")
	}
}

func TestAuthFailureThrottle_PerIPIsolation(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthFailureThrottle(1, time.Minute, clk.Now)

	bad := "203.0.113.10"
	good := "203.0.113.11"
	th.RecordFailure(bad)
	if th.Allowed(bad) {
		t.Fatal("bad IP should be throttled")
	}
	if !th.Allowed(good) {
		t.Fatal("a different IP must not be affected by another IP's failures")
	}
}

func TestAuthFailureThrottle_ThrottledAttemptsDoNotExtendWindow(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	th := NewAuthFailureThrottle(1, time.Minute, clk.Now)

	ip := "203.0.113.12"
	th.RecordFailure(ip) // single failure at t0 trips the limit
	if th.Allowed(ip) {
		t.Fatal("should be throttled")
	}
	// Keep probing (which we do NOT record) right up until the window edge.
	clk.Advance(59 * time.Second)
	if th.Allowed(ip) {
		t.Fatal("still throttled within the window")
	}
	// Just past t0+window the lone failure ages out regardless of the probes.
	clk.Advance(2 * time.Second)
	if !th.Allowed(ip) {
		t.Fatal("window must drain on schedule; throttled probes must not extend it")
	}
}

func TestAuthFailureThrottle_NilAndEmptyAreNoops(t *testing.T) {
	var th *AuthFailureThrottle // disabled (limit <= 0 path returns nil)
	if !th.Allowed("1.2.3.4") {
		t.Fatal("nil throttle must allow")
	}
	th.RecordFailure("1.2.3.4") // must not panic
	th.Reset("1.2.3.4")         // must not panic

	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	real := NewAuthFailureThrottle(1, time.Minute, clk.Now)
	// Empty IP is never throttled and never recorded (tests / unix sockets).
	real.RecordFailure("")
	if !real.Allowed("") {
		t.Fatal("empty IP must always be allowed")
	}
	if real.size() != 0 {
		t.Fatalf("empty IP must not be tracked; size=%d", real.size())
	}
}

func TestNewAuthFailureThrottle_DisabledWhenLimitNonPositive(t *testing.T) {
	if NewAuthFailureThrottle(0, time.Minute, nil) != nil {
		t.Fatal("limit 0 should disable the throttle (nil)")
	}
	if NewAuthFailureThrottle(-1, time.Minute, nil) != nil {
		t.Fatal("negative limit should disable the throttle (nil)")
	}
}
