// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

func TestCircuitBreaker_StaysClosedBelowThreshold(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 3,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	cb.RecordBounce("user@gmail.com")
	cb.RecordBounce("other@gmail.com")

	if cb.IsOpen("test@gmail.com") {
		t.Fatal("breaker should be closed with only 2 bounces (threshold=3)")
	}
}

func TestCircuitBreaker_OpensAtThreshold(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 3,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("b@gmail.com")
	cb.RecordBounce("c@gmail.com")

	if !cb.IsOpen("test@gmail.com") {
		t.Fatal("breaker should be open after 3 bounces")
	}
}

func TestCircuitBreaker_DomainIsolation(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 2,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("b@gmail.com")

	if !cb.IsOpen("x@gmail.com") {
		t.Fatal("gmail.com breaker should be open")
	}
	if cb.IsOpen("x@proton.me") {
		t.Fatal("proton.me breaker should be closed — no bounces to that domain")
	}
}

func TestCircuitBreaker_ResetsAfterCooldown(t *testing.T) {
	now := time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 2,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	cb.nowFunc = func() time.Time { return now }

	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("b@gmail.com")

	if !cb.IsOpen("x@gmail.com") {
		t.Fatal("breaker should be open immediately after threshold")
	}

	// Advance 1h59m — still within cooldown
	now = now.Add(1*time.Hour + 59*time.Minute)
	if !cb.IsOpen("x@gmail.com") {
		t.Fatal("breaker should still be open within cooldown")
	}

	// Advance past cooldown
	now = now.Add(2 * time.Minute)
	if cb.IsOpen("x@gmail.com") {
		t.Fatal("breaker should reset after cooldown expires")
	}
}

func TestCircuitBreaker_WindowPruning(t *testing.T) {
	now := time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 3,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	cb.nowFunc = func() time.Time { return now }

	// 2 bounces at T=0
	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("b@gmail.com")

	// Advance past the window so those 2 age out
	now = now.Add(1*time.Hour + 1*time.Minute)

	// 1 more bounce — only 1 in the current window, not 3
	cb.RecordBounce("c@gmail.com")

	if cb.IsOpen("x@gmail.com") {
		t.Fatal("old bounces should age out of the window — only 1 recent bounce, threshold=3")
	}
}

func TestCircuitBreaker_OpenDomains(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 1,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("a@terpmail.umd.edu")

	domains := cb.OpenDomains()
	if len(domains) != 2 {
		t.Fatalf("expected 2 open domains, got %d: %v", len(domains), domains)
	}

	found := map[string]bool{}
	for _, d := range domains {
		found[d] = true
	}
	if !found["gmail.com"] || !found["terpmail.umd.edu"] {
		t.Fatalf("expected gmail.com and terpmail.umd.edu, got %v", domains)
	}
}

func TestCircuitBreaker_CaseInsensitiveDomain(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 2,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	cb.RecordBounce("a@Gmail.COM")
	cb.RecordBounce("b@gmail.com")

	if !cb.IsOpen("x@GMAIL.com") {
		t.Fatal("domain matching should be case-insensitive")
	}
}

func TestCircuitBreaker_InvalidRecipient(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 1,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})

	// Should not panic on bad input
	cb.RecordBounce("nodomain")
	cb.RecordBounce("")
	cb.RecordBounce("trailing@")

	if cb.IsOpen("nodomain") {
		t.Fatal("invalid recipient should not trip breaker")
	}
}

func TestCircuitBreaker_DefaultConfig(t *testing.T) {
	cb := NewDestinationCircuitBreaker(DefaultCircuitBreakerConfig())
	if cb.cfg.Threshold != 3 {
		t.Fatalf("expected threshold=3, got %d", cb.cfg.Threshold)
	}
	if cb.cfg.Window != 1*time.Hour {
		t.Fatalf("expected window=1h, got %s", cb.cfg.Window)
	}
	if cb.cfg.Cooldown != 2*time.Hour {
		t.Fatalf("expected cooldown=2h, got %s", cb.cfg.Cooldown)
	}
}

func TestCircuitBreaker_RetripsAfterCooldownIfBouncesContinue(t *testing.T) {
	now := time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 2,
		Window:    1 * time.Hour,
		Cooldown:  30 * time.Minute,
	})
	cb.nowFunc = func() time.Time { return now }

	// Trip the breaker
	cb.RecordBounce("a@gmail.com")
	cb.RecordBounce("b@gmail.com")
	if !cb.IsOpen("x@gmail.com") {
		t.Fatal("should be open")
	}

	// Wait for cooldown to expire
	now = now.Add(31 * time.Minute)
	if cb.IsOpen("x@gmail.com") {
		t.Fatal("should have reset after cooldown")
	}

	// Bounce again — should re-trip
	cb.RecordBounce("c@gmail.com")
	cb.RecordBounce("d@gmail.com")
	if !cb.IsOpen("x@gmail.com") {
		t.Fatal("should re-trip after new bounces exceed threshold")
	}
}
