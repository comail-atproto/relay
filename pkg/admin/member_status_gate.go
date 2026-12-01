// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"strconv"
	"sync"
	"time"
)

// memberStatusGate bounds authenticated status checks with a per-DID rolling
// budget and per-DID and process-wide concurrency limits. Admission never
// waits for a slot, leaving resources available for message submission.
type memberStatusGate struct {
	rate                *rateLimiter
	global              chan struct{}
	perMemberConcurrent int

	mu       sync.Mutex
	inFlight map[string]int
}

func newMemberStatusGate(rateLimit int, rateWindow time.Duration, perMemberConcurrent, globalConcurrent int, clock func() time.Time) *memberStatusGate {
	if perMemberConcurrent < 1 {
		perMemberConcurrent = 1
	}
	if globalConcurrent < 1 {
		globalConcurrent = 1
	}
	return &memberStatusGate{
		rate:                newRateLimiter(rateLimit, rateWindow, clock),
		global:              make(chan struct{}, globalConcurrent),
		perMemberConcurrent: perMemberConcurrent,
		inFlight:            make(map[string]int),
	}
}

func (g *memberStatusGate) acquire(did string) (release func(), retryAfter time.Duration, ok bool) {
	if g == nil {
		return func() {}, 0, true
	}
	if !g.rate.Allow(did) {
		return nil, g.rate.RetryAfter(did), false
	}
	select {
	case g.global <- struct{}{}:
	default:
		return nil, time.Second, false
	}

	g.mu.Lock()
	if g.inFlight[did] >= g.perMemberConcurrent {
		g.mu.Unlock()
		<-g.global
		return nil, time.Second, false
	}
	g.inFlight[did]++
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.inFlight[did]--
			if g.inFlight[did] == 0 {
				delete(g.inFlight, did)
			}
			g.mu.Unlock()
			<-g.global
		})
	}, 0, true
}

func retryAfterHeader(wait time.Duration) string {
	seconds := int((wait + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}
