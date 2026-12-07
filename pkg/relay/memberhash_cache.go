// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"sync"
	"time"
)

// MemberHashCache resolves VERP hashes to member DIDs in this process.
// A confirmed miss goes in the negative cache for five minutes by default.
// During that time, the same hash skips the table scan. Misses for different
// hashes can trigger a full reload at most once every 30 seconds by default. PeriodicRebuild also reloads the cache
// in the background to find new members without waiting for a miss.
type MemberHashCache struct {
	mu          sync.RWMutex
	positive    map[string]string    // hash → DID
	negative    map[string]time.Time // hash → expiry
	lastRebuild time.Time

	rebuildInterval time.Duration
	negTTL          time.Duration
	maxNeg          int

	rebuild func() (map[string]string, error)
	now     func() time.Time
	metrics MemberHashMetrics
}

// MemberHashMetrics is the narrow metrics surface used by MemberHashCache.
// Implementations record counts to Prometheus; nil-safe in tests.
type MemberHashMetrics interface {
	IncMemberHashHit()         // positive cache hit
	IncMemberHashNegHit()      // negative cache hit (DoS short-circuit)
	IncMemberHashMiss()        // confirmed miss after rebuild
	IncMemberHashRebuild()     // a rebuild ran
	IncMemberHashRebuildSkip() // rebuild rate-limited
	SetMemberHashSize(positive, negative int)
}

// MemberHashCacheConfig configures a MemberHashCache.
type MemberHashCacheConfig struct {
	// Rebuild loads the current positive cache from the source of truth.
	// Required.
	Rebuild func() (map[string]string, error)
	// RebuildInterval is the minimum gap between successive rebuilds. Default 30s.
	RebuildInterval time.Duration
	// NegTTL is how long a hash stays in the negative cache. Default 5min.
	NegTTL time.Duration
	// MaxNegative caps the negative-cache size. Default 10000.
	MaxNegative int
	// Now overrides time.Now (for tests). Default time.Now.
	Now func() time.Time
	// Metrics receives counters/gauges. nil → no-op.
	Metrics MemberHashMetrics
}

// NewMemberHashCache builds a lookup from cfg. It performs the initial
// rebuild synchronously so the cache is warm before the first request.
func NewMemberHashCache(cfg MemberHashCacheConfig) *MemberHashCache {
	if cfg.Rebuild == nil {
		panic("MemberHashCache: Rebuild is required")
	}
	if cfg.RebuildInterval == 0 {
		cfg.RebuildInterval = 30 * time.Second
	}
	if cfg.NegTTL == 0 {
		cfg.NegTTL = 5 * time.Minute
	}
	if cfg.MaxNegative == 0 {
		cfg.MaxNegative = 10000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Metrics == nil {
		cfg.Metrics = noopMemberHashMetrics{}
	}
	h := &MemberHashCache{
		positive:        map[string]string{},
		negative:        map[string]time.Time{},
		rebuildInterval: cfg.RebuildInterval,
		negTTL:          cfg.NegTTL,
		maxNeg:          cfg.MaxNegative,
		rebuild:         cfg.Rebuild,
		now:             cfg.Now,
		metrics:         cfg.Metrics,
	}
	// Initial warm-up — block until the first load completes so we don't
	// serve traffic with an empty positive cache.
	h.runRebuild(true)
	return h
}

// Lookup returns (DID, true) for known members, ("", false) otherwise.
// Negative-cached misses short-circuit without touching the store.
func (h *MemberHashCache) Lookup(hash string) (string, bool) {
	now := h.now()

	h.mu.RLock()
	if did, ok := h.positive[hash]; ok {
		h.mu.RUnlock()
		h.metrics.IncMemberHashHit()
		return did, true
	}
	if exp, ok := h.negative[hash]; ok && now.Before(exp) {
		h.mu.RUnlock()
		h.metrics.IncMemberHashNegHit()
		return "", false
	}
	mayRebuild := now.Sub(h.lastRebuild) >= h.rebuildInterval
	h.mu.RUnlock()

	if mayRebuild {
		h.runRebuild(false)
		h.mu.RLock()
		if did, ok := h.positive[hash]; ok {
			h.mu.RUnlock()
			h.metrics.IncMemberHashHit()
			return did, true
		}
		h.mu.RUnlock()
	}

	h.recordMiss(hash, now)
	h.metrics.IncMemberHashMiss()
	return "", false
}

// runRebuild reloads the positive cache. force=true bypasses the interval
// gate (used at construction). When the gate fires, the rebuild is skipped.
func (h *MemberHashCache) runRebuild(force bool) {
	h.mu.Lock()
	if !force && h.now().Sub(h.lastRebuild) < h.rebuildInterval {
		h.mu.Unlock()
		h.metrics.IncMemberHashRebuildSkip()
		return
	}
	h.lastRebuild = h.now()
	h.mu.Unlock()

	newMap, err := h.rebuild()
	if err != nil {
		// Keep the old positive map; a transient store error shouldn't
		// blow away cached members. The next interval will retry.
		return
	}

	h.mu.Lock()
	h.positive = newMap
	// Drop negative entries that are now positive — happens when a member
	// enrolls between our last rebuild and now.
	for hash := range newMap {
		delete(h.negative, hash)
	}
	posLen, negLen := len(h.positive), len(h.negative)
	h.mu.Unlock()

	h.metrics.IncMemberHashRebuild()
	h.metrics.SetMemberHashSize(posLen, negLen)
}

// recordMiss inserts a negative-cache entry, evicting if at capacity.
func (h *MemberHashCache) recordMiss(hash string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if len(h.negative) >= h.maxNeg {
		// First sweep: drop expired entries.
		for k, exp := range h.negative {
			if !exp.After(now) {
				delete(h.negative, k)
			}
		}
		// Still full? Drop ~10% via Go's randomized map iteration. Not a
		// perfect LRU but the negative cache is purely an optimization —
		// any eviction simply means the next miss for that hash takes the
		// rebuild-rate-limited slow path.
		if len(h.negative) >= h.maxNeg {
			toDrop := h.maxNeg / 10
			if toDrop < 1 {
				toDrop = 1
			}
			for k := range h.negative {
				delete(h.negative, k)
				toDrop--
				if toDrop <= 0 {
					break
				}
			}
		}
	}
	h.negative[hash] = now.Add(h.negTTL)
	h.metrics.SetMemberHashSize(len(h.positive), len(h.negative))
}

// PeriodicRebuild runs in a goroutine and rebuilds the positive cache on
// each tick, picking up newly enrolled members without waiting for a miss.
func (h *MemberHashCache) PeriodicRebuild(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.runRebuild(true)
		}
	}
}

// Sizes returns (positive, negative) counts. Test/debug helper.
func (h *MemberHashCache) Sizes() (positive, negative int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.positive), len(h.negative)
}

type noopMemberHashMetrics struct{}

func (noopMemberHashMetrics) IncMemberHashHit()              {}
func (noopMemberHashMetrics) IncMemberHashNegHit()           {}
func (noopMemberHashMetrics) IncMemberHashMiss()             {}
func (noopMemberHashMetrics) IncMemberHashRebuild()          {}
func (noopMemberHashMetrics) IncMemberHashRebuildSkip()      {}
func (noopMemberHashMetrics) SetMemberHashSize(_ int, _ int) {}
