// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"log"
	"strings"
	"sync"
	"time"
)

// DestinationCircuitBreaker tracks per-recipient-domain bounces and
// blocks warmup sends to domains that are repeatedly rejecting mail.
// Without this, the warmup job hammers bouncing destinations every
// tick, actively harming IP reputation with each rejected message.
//
// Process-local (in-memory). A relay restart resets all breakers, which
// is fine — the worst case is one extra bounce before the breaker
// re-trips. Persistence would add complexity for minimal benefit since
// most temporary blocks resolve within hours.
type DestinationCircuitBreaker struct {
	mu      sync.Mutex
	domains map[string]*domainBounceState
	cfg     CircuitBreakerConfig
	nowFunc func() time.Time
}

type domainBounceState struct {
	bounces []time.Time // timestamps of recent bounces within the window
	openAt  time.Time   // when the breaker tripped (zero = closed)
}

// CircuitBreakerConfig tunes the breaker thresholds.
type CircuitBreakerConfig struct {
	// Threshold is the number of bounces within Window that trips the
	// breaker. Default: 3.
	Threshold int

	// Window is the rolling time window for counting bounces.
	// Default: 1 hour.
	Window time.Duration

	// Cooldown is how long the breaker stays open after tripping.
	// Default: 2 hours.
	Cooldown time.Duration
}

// DefaultCircuitBreakerConfig returns sensible defaults: 3 bounces in
// 1 hour trips, 2-hour cooldown before retrying.
func DefaultCircuitBreakerConfig() CircuitBreakerConfig {
	return CircuitBreakerConfig{
		Threshold: 3,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	}
}

// NewDestinationCircuitBreaker creates a breaker with the given config.
func NewDestinationCircuitBreaker(cfg CircuitBreakerConfig) *DestinationCircuitBreaker {
	if cfg.Threshold <= 0 {
		cfg.Threshold = 3
	}
	if cfg.Window <= 0 {
		cfg.Window = 1 * time.Hour
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 2 * time.Hour
	}
	return &DestinationCircuitBreaker{
		domains: make(map[string]*domainBounceState),
		cfg:     cfg,
		nowFunc: time.Now,
	}
}

// RecordBounce records a bounce to the given recipient email address.
// Extracts the domain automatically. Safe for concurrent use.
func (cb *DestinationCircuitBreaker) RecordBounce(recipient string) {
	domain := recipientToDomain(recipient)
	if domain == "" {
		return
	}

	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFunc()
	state, ok := cb.domains[domain]
	if !ok {
		state = &domainBounceState{}
		cb.domains[domain] = state
	}

	state.bounces = append(state.bounces, now)
	cb.pruneBouncesLocked(state, now)

	if len(state.bounces) >= cb.cfg.Threshold && state.openAt.IsZero() {
		state.openAt = now
		log.Printf("warmup.circuit_breaker.open: domain=%s bounces=%d threshold=%d cooldown=%s",
			domain, len(state.bounces), cb.cfg.Threshold, cb.cfg.Cooldown)
	}
}

// IsOpen returns true if the breaker is tripped for the given
// recipient email address's domain — the caller should skip the send.
func (cb *DestinationCircuitBreaker) IsOpen(recipient string) bool {
	domain := recipientToDomain(recipient)
	if domain == "" {
		return false
	}

	cb.mu.Lock()
	defer cb.mu.Unlock()

	state, ok := cb.domains[domain]
	if !ok {
		return false
	}

	now := cb.nowFunc()

	if !state.openAt.IsZero() {
		if now.Sub(state.openAt) >= cb.cfg.Cooldown {
			state.openAt = time.Time{}
			cb.pruneBouncesLocked(state, now)
			log.Printf("warmup.circuit_breaker.reset: domain=%s", domain)
			return false
		}
		return true
	}

	return false
}

// OpenDomains returns the list of domains currently blocked by the
// breaker. Diagnostic/admin use.
func (cb *DestinationCircuitBreaker) OpenDomains() []string {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.nowFunc()
	var out []string
	for domain, state := range cb.domains {
		if !state.openAt.IsZero() && now.Sub(state.openAt) < cb.cfg.Cooldown {
			out = append(out, domain)
		}
	}
	return out
}

func (cb *DestinationCircuitBreaker) pruneBouncesLocked(state *domainBounceState, now time.Time) {
	cutoff := now.Add(-cb.cfg.Window)
	i := 0
	for i < len(state.bounces) && state.bounces[i].Before(cutoff) {
		i++
	}
	if i > 0 {
		state.bounces = state.bounces[i:]
	}
}

func recipientToDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(email[at+1:])
}
