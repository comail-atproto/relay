// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// DKIMDNSResult reports whether each DKIM selector's DNS TXT record
// matches the public key derived from the stored private key material.
type DKIMDNSResult struct {
	RSAMatch    bool
	EdMatch     bool
	RSALookupOK bool
	EdLookupOK  bool
	RSAMissing  bool
	EdMissing   bool

	RSAError string
	EdError  string
}

// Healthy returns true only when both RSA and Ed25519 records match.
func (r *DKIMDNSResult) Healthy() bool {
	return r.RSAMatch && r.EdMatch
}

// CheckDKIMDNS derives the expected DNS TXT records from stored DKIM
// private keys and compares them against live DNS. Used as a pre-flight
// gate before warmup/send and as a health indicator on the domain page.
func CheckDKIMDNS(ctx context.Context, domain string, keys *DKIMKeys) *DKIMDNSResult {
	return checkDKIMDNS(ctx, domain, keys, keys.RSADNSRecord(), keys.EdDNSRecord())
}

func checkDKIMDNS(ctx context.Context, domain string, keys *DKIMKeys, expectedRSA, expectedEd string) *DKIMDNSResult {
	result := &DKIMDNSResult{}

	resolver := net.DefaultResolver

	rsaName := fmt.Sprintf("%s._domainkey.%s", keys.RSASelectorName(), domain)
	edName := fmt.Sprintf("%s._domainkey.%s", keys.EdSelectorName(), domain)

	rsaTXTs, err := resolver.LookupTXT(ctx, rsaName)
	if err != nil {
		result.RSAError = err.Error()
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			result.RSAMissing = dnsErr.IsNotFound
		}
	} else {
		result.RSALookupOK = true
		result.RSAMissing = len(rsaTXTs) == 0
		result.RSAMatch = dns.DKIMRecordsMatch(rsaTXTs, expectedRSA)
		if !result.RSAMatch {
			result.RSAError = "DNS record does not match stored key"
		}
	}

	edTXTs, err := resolver.LookupTXT(ctx, edName)
	if err != nil {
		result.EdError = err.Error()
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			result.EdMissing = dnsErr.IsNotFound
		}
	} else {
		result.EdLookupOK = true
		result.EdMissing = len(edTXTs) == 0
		result.EdMatch = dns.DKIMRecordsMatch(edTXTs, expectedEd)
		if !result.EdMatch {
			result.EdError = "DNS record does not match stored key"
		}
	}

	return result
}

type dkimCacheEntry struct {
	selector  string
	rsaRecord string
	edRecord  string
	healthy   bool
	detail    string
	at        time.Time
}

// DKIMDNSCache wraps CheckDKIMDNS with a per-domain TTL cache so the
// send path doesn't hit DNS on every message with the same keys.
type DKIMDNSCache struct {
	ttl     time.Duration
	mu      sync.Mutex
	m       map[string]dkimCacheEntry
	pending map[string]*dkimCacheEntry
}

func NewDKIMDNSCache(ttl time.Duration) *DKIMDNSCache {
	return &DKIMDNSCache{
		ttl:     ttl,
		m:       make(map[string]dkimCacheEntry),
		pending: make(map[string]*dkimCacheEntry),
	}
}

// Check returns (healthy, detail). On cache miss or expiry it does a
// live DNS lookup. DNS errors are treated as "unknown" and allowed
// through (fail-open) so a transient resolver blip doesn't block all
// sends — only a confirmed mismatch is a hard block.
func (c *DKIMDNSCache) Check(ctx context.Context, domain string, keys *DKIMKeys) (bool, string) {
	rsaRecord, edRecord := keys.RSADNSRecord(), keys.EdDNSRecord()
	c.mu.Lock()
	entry, ok := c.m[domain]
	if ok && entry.selector == keys.Selector && entry.rsaRecord == rsaRecord && entry.edRecord == edRecord && time.Since(entry.at) < c.ttl {
		c.mu.Unlock()
		return entry.healthy, entry.detail
	}
	lookup := &dkimCacheEntry{selector: keys.Selector, rsaRecord: rsaRecord, edRecord: edRecord}
	c.pending[domain] = lookup
	c.mu.Unlock()

	result := checkDKIMDNS(ctx, domain, keys, rsaRecord, edRecord)

	temporaryFailure := !result.RSAMatch && !result.EdMatch && !result.RSAMissing && !result.EdMissing &&
		isLookupFailure(result.RSAError) && isLookupFailure(result.EdError)
	healthy := result.Healthy() || temporaryFailure
	var detail string
	if !healthy {
		var parts []string
		if !result.RSAMatch {
			parts = append(parts, "RSA: "+result.RSAError)
		}
		if !result.EdMatch {
			parts = append(parts, "Ed25519: "+result.EdError)
		}
		detail = strings.Join(parts, "; ")
	}

	c.mu.Lock()
	// Only the latest lookup can fill the cache. Invalidate clears its slot.
	if c.pending[domain] == lookup {
		delete(c.pending, domain)
		if ctx.Err() == nil && !temporaryFailure {
			lookup.healthy, lookup.detail, lookup.at = healthy, detail, time.Now()
			c.m[domain] = *lookup
		}
	}
	c.mu.Unlock()
	return healthy, detail
}

// Invalidate removes a domain from the cache, forcing the next Check
// to do a live lookup.
func (c *DKIMDNSCache) Invalidate(domain string) {
	c.mu.Lock()
	delete(c.m, domain)
	delete(c.pending, domain)
	c.mu.Unlock()
}

func isLookupFailure(errStr string) bool {
	for _, sig := range []string{"no such host", "server misbehaving", "i/o timeout", "connection refused"} {
		if strings.Contains(errStr, sig) {
			return true
		}
	}
	return false
}
