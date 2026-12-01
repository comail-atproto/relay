// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type memberHashCacheMetrics struct {
	hit, neg, miss, rebuild, rebuildSkip atomic.Int64
}

func (m *memberHashCacheMetrics) IncMemberHashHit()              { m.hit.Add(1) }
func (m *memberHashCacheMetrics) IncMemberHashNegHit()           { m.neg.Add(1) }
func (m *memberHashCacheMetrics) IncMemberHashMiss()             { m.miss.Add(1) }
func (m *memberHashCacheMetrics) IncMemberHashRebuild()          { m.rebuild.Add(1) }
func (m *memberHashCacheMetrics) IncMemberHashRebuildSkip()      { m.rebuildSkip.Add(1) }
func (m *memberHashCacheMetrics) SetMemberHashSize(_ int, _ int) {}

func newCacheForTest(t *testing.T, members map[string]string, clock *fakeClock) (*MemberHashCache, *atomic.Int64, *memberHashCacheMetrics) {
	t.Helper()
	var rebuildCalls atomic.Int64
	mu := sync.Mutex{}
	current := members
	rebuild := func() (map[string]string, error) {
		rebuildCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		out := make(map[string]string, len(current))
		for k, v := range current {
			out[k] = v
		}
		return out, nil
	}
	mx := &memberHashCacheMetrics{}
	h := NewMemberHashCache(MemberHashCacheConfig{
		Rebuild:         rebuild,
		RebuildInterval: 30 * time.Second,
		NegTTL:          5 * time.Minute,
		MaxNegative:     100,
		Now:             clock.Now,
		Metrics:         mx,
	})
	return h, &rebuildCalls, mx
}

func TestMemberHashCache_Hit(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	h, _, mx := newCacheForTest(t, map[string]string{"hash-a": "did:plc:aaa"}, clock)

	did, ok := h.Lookup("hash-a")
	if !ok || did != "did:plc:aaa" {
		t.Fatalf("got (%q,%v), want (did:plc:aaa,true)", did, ok)
	}
	if mx.hit.Load() != 1 {
		t.Errorf("hit counter=%d, want 1", mx.hit.Load())
	}
}

func TestMemberHashCache_NegativeCacheShortCircuits(t *testing.T) {
	// The DoS regression fix: a fake hash should NOT trigger a full-table
	// rebuild on every subsequent miss within the negative TTL.
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	h, rebuildCalls, mx := newCacheForTest(t, map[string]string{}, clock)

	initialRebuilds := rebuildCalls.Load() // 1 from constructor

	// First miss: triggers a rebuild (the bucket allowed it because
	// lastRebuild is "now" but constructor used force=true so let's wait
	// past the interval first).
	clock.Advance(31 * time.Second)
	if _, ok := h.Lookup("attacker-fake-1"); ok {
		t.Fatal("unexpected hit for fake hash")
	}
	if mx.miss.Load() != 1 {
		t.Errorf("miss counter=%d, want 1", mx.miss.Load())
	}
	if rebuildCalls.Load() != initialRebuilds+1 {
		t.Errorf("rebuild calls=%d, want %d (one rebuild after interval)", rebuildCalls.Load(), initialRebuilds+1)
	}

	// 1000 follow-up lookups for the SAME fake hash within the negTTL must
	// short-circuit on the negative cache.
	for i := 0; i < 1000; i++ {
		if _, ok := h.Lookup("attacker-fake-1"); ok {
			t.Fatal("unexpected hit for fake hash on repeat lookup")
		}
	}
	if mx.neg.Load() != 1000 {
		t.Errorf("negative-cache hits=%d, want 1000", mx.neg.Load())
	}
	if got := rebuildCalls.Load(); got != initialRebuilds+1 {
		t.Errorf("rebuild fired during negative-cached lookups: got=%d, want %d", got, initialRebuilds+1)
	}
}

func TestMemberHashCache_RebuildIsRateLimited(t *testing.T) {
	// 100 distinct fake hashes within a single 30s window should produce at
	// most 1 rebuild — the rate limit prevents stampede.
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	h, rebuildCalls, _ := newCacheForTest(t, map[string]string{}, clock)
	initial := rebuildCalls.Load()

	// First lookup post-construction has lastRebuild = now, so within
	// interval — rebuild should be skipped on the first call too.
	for i := 0; i < 100; i++ {
		hash := "fake-" + string(rune('A'+i%26)) + string(rune('0'+i/26))
		h.Lookup(hash)
	}

	rebuilds := rebuildCalls.Load() - initial
	if rebuilds > 1 {
		t.Errorf("rebuild fired %d times within interval, want ≤1", rebuilds)
	}
}

func TestMemberHashCache_NegativeTTLExpiresAndRebuildAdmitsNewMember(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	members := map[string]string{}
	mu := sync.Mutex{}
	rebuild := func() (map[string]string, error) {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]string{}
		for k, v := range members {
			out[k] = v
		}
		return out, nil
	}
	h := NewMemberHashCache(MemberHashCacheConfig{
		Rebuild:         rebuild,
		RebuildInterval: 30 * time.Second,
		NegTTL:          5 * time.Minute,
		MaxNegative:     100,
		Now:             clock.Now,
	})

	// 1) Member doesn't exist yet — first lookup misses + caches negatively.
	clock.Advance(31 * time.Second)
	if _, ok := h.Lookup("hash-late"); ok {
		t.Fatal("unexpected hit before enrollment")
	}

	// 2) Member enrolls (in the source) and the negative cache is still hot.
	mu.Lock()
	members["hash-late"] = "did:plc:late"
	mu.Unlock()

	// Within negTTL but past rebuildInterval: lookup should hit the
	// negative cache and NOT see the new member yet.
	clock.Advance(31 * time.Second)
	if _, ok := h.Lookup("hash-late"); ok {
		t.Error("negative cache failed to short-circuit during TTL")
	}

	// 3) After negTTL expires AND rebuild interval has passed, the lookup
	// should rebuild and admit the new member.
	clock.Advance(6 * time.Minute) // past 5min negTTL
	did, ok := h.Lookup("hash-late")
	if !ok || did != "did:plc:late" {
		t.Errorf("late enrollment not picked up: did=%q ok=%v", did, ok)
	}
}

func TestMemberHashCache_RebuildErrorPreservesPositiveCache(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	rebuild := func() (map[string]string, error) {
		return nil, errors.New("transient db error")
	}
	// Construct with a working rebuild first, so we have something cached.
	cfg := MemberHashCacheConfig{
		Rebuild: func() (map[string]string, error) {
			return map[string]string{"hash-a": "did:plc:aaa"}, nil
		},
		RebuildInterval: 30 * time.Second,
		NegTTL:          5 * time.Minute,
		MaxNegative:     100,
		Now:             clock.Now,
	}
	h := NewMemberHashCache(cfg)

	// Swap in a failing rebuild and force it to run.
	h.rebuild = rebuild
	clock.Advance(31 * time.Second)
	h.runRebuild(true)

	// Positive cache must still work despite the rebuild error.
	did, ok := h.Lookup("hash-a")
	if !ok || did != "did:plc:aaa" {
		t.Errorf("positive cache lost on rebuild error: did=%q ok=%v", did, ok)
	}
}

func TestMemberHashCache_NegativeCapEvictsExpiredFirst(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	rebuild := func() (map[string]string, error) { return map[string]string{}, nil }
	h := NewMemberHashCache(MemberHashCacheConfig{
		Rebuild:         rebuild,
		RebuildInterval: 30 * time.Second,
		NegTTL:          1 * time.Minute,
		MaxNegative:     10,
		Now:             clock.Now,
	})

	// Fill negative cache with 10 entries.
	clock.Advance(31 * time.Second)
	for i := 0; i < 10; i++ {
		h.Lookup("fake-" + string(rune('A'+i)))
	}
	_, neg := h.Sizes()
	if neg != 10 {
		t.Fatalf("negative size=%d after fill, want 10", neg)
	}

	// All entries expire.
	clock.Advance(2 * time.Minute)

	// Inserting one more should sweep expired and end up well below cap.
	h.Lookup("fake-NEW")
	_, neg = h.Sizes()
	if neg > 1 {
		t.Errorf("expired entries not swept: negative size=%d, want 1", neg)
	}
}

func TestMemberHashCache_HitDoesNotTriggerRebuild(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	h, rebuildCalls, _ := newCacheForTest(t, map[string]string{"hash-a": "did:plc:aaa"}, clock)
	initial := rebuildCalls.Load()

	// 1000 hits should never re-rebuild.
	clock.Advance(10 * time.Minute)
	for i := 0; i < 1000; i++ {
		h.Lookup("hash-a")
	}
	if rebuildCalls.Load() != initial {
		t.Errorf("rebuild fired during pure hit traffic: %d→%d", initial, rebuildCalls.Load())
	}
}
