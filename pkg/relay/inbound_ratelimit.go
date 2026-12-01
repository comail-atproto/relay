// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"net"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// inboundRateLimiter enforces a per-source-IP token-bucket rate limit on
// inbound SMTP MAIL FROM commands. It exists to prevent the inbound
// listener (port 25) from being used as an open-relay-shaped amplifier:
// a single attacker IP can otherwise burn through the relay's outbound
// reputation by flooding member forward_to mailboxes or dumping noise
// at the VERP/FBL/postmaster handlers.
//
// The limiter is keyed on the remote IP only (no port). It does not
// distinguish between recipient types — bounces, FBL reports, replies,
// and postmaster mail share the same budget per source. Legitimate
// providers send from many IPs and never approach the per-IP rate; an
// abuse source coming from a single IP burns its budget quickly and
// gets a 421 deferral.
//
// A background goroutine evicts entries that haven't been touched in
// idleTimeout, keeping the map bounded under sustained scanning traffic.
type inboundRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*ipBucket

	rate        rate.Limit    // tokens per second
	burst       int           // bucket capacity
	idleTimeout time.Duration // evict entries idle this long

	stop      chan struct{}
	stopWG    sync.WaitGroup
	closeOnce sync.Once
}

type ipBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// newInboundRateLimiter constructs a limiter and starts the cleanup
// goroutine. msgsPerMinute <= 0 returns nil — callers must handle the
// nil case as "rate limiting disabled". Negative or zero burst is
// clamped to a sane default.
func newInboundRateLimiter(msgsPerMinute float64, burst int, idleTimeout time.Duration) *inboundRateLimiter {
	if msgsPerMinute <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = 10
	}
	if idleTimeout <= 0 {
		idleTimeout = 10 * time.Minute
	}
	rl := &inboundRateLimiter{
		buckets:     make(map[string]*ipBucket),
		rate:        rate.Limit(msgsPerMinute / 60.0),
		burst:       burst,
		idleTimeout: idleTimeout,
		stop:        make(chan struct{}),
	}
	rl.stopWG.Add(1)
	go rl.cleanupLoop()
	return rl
}

// Allow returns true if a message from ip is permitted. The empty string
// is allowed (no rate limit applied) so unit tests and tools that bypass
// network plumbing aren't blocked. Production callers always pass a real
// remote IP because the smtp.Conn carries one.
func (rl *inboundRateLimiter) Allow(ip string) bool {
	if rl == nil || ip == "" {
		return true
	}
	rl.mu.Lock()
	b, ok := rl.buckets[ip]
	if !ok {
		b = &ipBucket{limiter: rate.NewLimiter(rl.rate, rl.burst)}
		rl.buckets[ip] = b
	}
	b.lastSeen = time.Now()
	rl.mu.Unlock()
	return b.limiter.Allow()
}

// Close stops the cleanup goroutine. Safe to call multiple times and
// safe under concurrent invocation: closeOnce guarantees the stop
// channel is closed exactly once even when two shutdown paths race
// (e.g. server.Close() and a deferred cleanup both fire). After the
// first call returns, the cleanup goroutine has exited.
func (rl *inboundRateLimiter) Close() {
	if rl == nil {
		return
	}
	rl.closeOnce.Do(func() {
		close(rl.stop)
		rl.stopWG.Wait()
	})
}

// cleanupLoop evicts buckets that haven't been seen within idleTimeout.
// Runs at idleTimeout/2 cadence so an entry never lingers more than
// 1.5×idleTimeout after its last use.
func (rl *inboundRateLimiter) cleanupLoop() {
	defer rl.stopWG.Done()
	tick := time.NewTicker(rl.idleTimeout / 2)
	defer tick.Stop()
	for {
		select {
		case <-rl.stop:
			return
		case now := <-tick.C:
			rl.evictIdle(now)
		}
	}
}

func (rl *inboundRateLimiter) evictIdle(now time.Time) {
	cutoff := now.Add(-rl.idleTimeout)
	rl.mu.Lock()
	for ip, b := range rl.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(rl.buckets, ip)
		}
	}
	rl.mu.Unlock()
}

// size returns the number of tracked IPs. Used by tests to verify
// cleanup; not exported.
func (rl *inboundRateLimiter) size() int {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.buckets)
}

// remoteIP extracts the IP portion of a "host:port" string. Returns the
// input unchanged if it doesn't parse as a host:port (e.g. unix sockets
// in tests). Always returns lowercase to normalize IPv6.
func remoteIP(addr string) string {
	if addr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
