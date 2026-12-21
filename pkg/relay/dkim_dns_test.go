// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDKIMDNSCacheDoesNotStoreCanceledLookup(t *testing.T) {
	keys, err := GenerateDKIMKeys("review")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		cancel()
		return nil, ctx.Err()
	}}
	t.Cleanup(func() { net.DefaultResolver = old })

	cache := NewDKIMDNSCache(5 * time.Minute)
	cache.Check(ctx, "example.test.", keys)
	if ctx.Err() == nil {
		t.Fatal("the lookup did not reach the resolver")
	}
	if _, ok := cache.m["example.test."]; ok {
		t.Fatal("the canceled lookup was cached")
	}
}

func TestDKIMDNSCache_Invalidate(t *testing.T) {
	cache := NewDKIMDNSCache(10 * time.Minute)
	cache.mu.Lock()
	cache.m["example.com"] = dkimCacheEntry{healthy: true, at: time.Now()}
	cache.mu.Unlock()

	cache.Invalidate("example.com")

	cache.mu.Lock()
	_, ok := cache.m["example.com"]
	cache.mu.Unlock()
	if ok {
		t.Error("Invalidate should remove domain from cache")
	}
}

func TestDKIMDNSCacheDoesNotRestoreInvalidatedLookup(t *testing.T) {
	const domain = "example.com"
	keys, err := GenerateDKIMKeys("current")
	if err != nil {
		t.Fatal(err)
	}
	serveTestDKIMRecords(t, map[string]string{
		keys.RSASelectorName() + "._domainkey." + domain + ".": keys.RSADNSRecord(),
		keys.EdSelectorName() + "._domainkey." + domain + ".":  keys.EdDNSRecord(),
	})
	cache := NewDKIMDNSCache(time.Minute)
	dial := net.DefaultResolver.Dial
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		cache.Invalidate(domain)
		return dial(ctx, network, address)
	}}
	if healthy, detail := cache.Check(t.Context(), domain, keys); !healthy {
		t.Fatalf("DNS lookup failed: %s", detail)
	}
	if _, ok := cache.m[domain]; ok {
		t.Fatal("the lookup restored the invalidated cache entry")
	}
}

func TestDKIMDNSCache_TTLExpiry(t *testing.T) {
	cache := NewDKIMDNSCache(1 * time.Millisecond)

	cache.mu.Lock()
	cache.m["example.com"] = dkimCacheEntry{healthy: false, detail: "stale", at: time.Now().Add(-time.Second)}
	cache.mu.Unlock()

	cache.mu.Lock()
	entry, ok := cache.m["example.com"]
	cache.mu.Unlock()
	if !ok {
		t.Fatal("entry should exist")
	}
	if time.Since(entry.at) < cache.ttl {
		t.Error("entry should be expired")
	}
}

func TestDKIMDNSCacheChecksNewKeys(t *testing.T) {
	oldKeys, err := GenerateDKIMKeys("old")
	if err != nil {
		t.Fatal(err)
	}
	newKeys, err := GenerateDKIMKeys("new")
	if err != nil {
		t.Fatal(err)
	}
	const domain = "example.com"
	serveTestDKIMRecords(t, map[string]string{
		"oldr._domainkey.example.com.": newKeys.RSADNSRecord(),
		"olde._domainkey.example.com.": newKeys.EdDNSRecord(),
		"newr._domainkey.example.com.": newKeys.RSADNSRecord(),
		"newe._domainkey.example.com.": newKeys.EdDNSRecord(),
	})
	cache := NewDKIMDNSCache(time.Minute)
	if healthy, detail := cache.Check(t.Context(), domain, oldKeys); healthy || detail == "" {
		t.Fatalf("old keys should have a DNS mismatch, got %t, %q", healthy, detail)
	}
	if healthy, detail := cache.Check(t.Context(), domain, newKeys); !healthy {
		t.Errorf("new published keys failed the DNS check: %s", detail)
	}
	replacement := *oldKeys
	replacement.Selector = newKeys.Selector
	if healthy, _ := cache.Check(t.Context(), domain, &replacement); healthy {
		t.Error("different keys under the same selector should have a DNS mismatch")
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
