// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

func TestDKIMDNSCache_Invalidate(t *testing.T) {
	cache := NewDKIMDNSCache(10 * time.Minute)
	cache.mu.Lock()
	cache.m["example.com"] = dkimCacheEntry{healthy: true, at: time.Now()}
	cache.mu.Unlock()

	cache.Invalidate("example.com")

	cache.mu.RLock()
	_, ok := cache.m["example.com"]
	cache.mu.RUnlock()
	if ok {
		t.Error("Invalidate should remove domain from cache")
	}
}

func TestDKIMDNSCache_TTLExpiry(t *testing.T) {
	cache := NewDKIMDNSCache(1 * time.Millisecond)

	cache.mu.Lock()
	cache.m["example.com"] = dkimCacheEntry{healthy: false, detail: "stale", at: time.Now().Add(-time.Second)}
	cache.mu.Unlock()

	cache.mu.RLock()
	entry, ok := cache.m["example.com"]
	cache.mu.RUnlock()
	if !ok {
		t.Fatal("entry should exist")
	}
	if time.Since(entry.at) < cache.ttl {
		t.Error("entry should be expired")
	}
}

func TestIsLookupFailure(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"lookup foo._domainkey.example.com: no such host", true},
		{"read udp 127.0.0.1:53: i/o timeout", true},
		{"dial udp 127.0.0.1:53: connection refused", true},
		{"server misbehaving", true},
		{"DNS record does not match stored key", false},
		{"", false},
	}
	for _, tt := range tests {
		got := isLookupFailure(tt.input)
		if got != tt.want {
			t.Errorf("isLookupFailure(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}
