// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// DNSGate checks DNS records before allowing SMTP sends.
// Only passing SPF and DKIM checks are cached so senders can retry after correcting DNS.
type DNSGate struct {
	verifier *dns.Verifier
	cacheTTL time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	result    dns.Result
	checkedAt time.Time
}

// DNSGateConfig configures the DNS gate.
type DNSGateConfig struct {
	Verifier *dns.Verifier
	CacheTTL time.Duration // default 1h
}

// NewDNSGate creates a DNS gate with the given configuration.
func NewDNSGate(cfg DNSGateConfig) *DNSGate {
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 1 * time.Hour
	}
	return &DNSGate{
		verifier: cfg.Verifier,
		cacheTTL: cfg.CacheTTL,
		cache:    make(map[string]cacheEntry),
	}
}

// CheckDomain checks the two DKIM selectors registered for a sending domain.
func (g *DNSGate) CheckDomain(ctx context.Context, domain *DomainInfo) error {
	var selectors []string
	if domain.DKIMSelector != "" {
		selectors = []string{domain.DKIMSelector + "r", domain.DKIMSelector + "e"}
	}
	return g.Check(ctx, domain.Domain, selectors)
}

// Check verifies DNS records for the domain. Returns nil if sending is allowed,
// or an error describing why DNS verification failed.
//
// Sending is allowed if SPF and DKIM records are present and correct.
// DMARC failures produce a log warning but do not block sending.
func (g *DNSGate) Check(ctx context.Context, domain string, dkimSelectors []string) error {
	domainLower := strings.ToLower(domain)

	result := g.lookup(ctx, domainLower, dkimSelectors)

	if !result.DMARC {
		log.Printf("dnsgate.warn: domain=%s reason=dmarc_missing", domain)
	}

	if result.CriticalPass() {
		return nil
	}

	var reasons []string
	for _, f := range result.Failures {
		fl := strings.ToLower(f)
		if strings.Contains(fl, "spf") || strings.Contains(fl, "dkim") {
			reasons = append(reasons, f)
		}
	}
	return fmt.Errorf("DNS verification failed for %s: %s", domain, strings.Join(reasons, "; "))
}

func (g *DNSGate) lookup(ctx context.Context, domain string, dkimSelectors []string) dns.Result {
	g.mu.RLock()
	entry, ok := g.cache[domain]
	g.mu.RUnlock()

	if ok && time.Since(entry.checkedAt) < g.cacheTTL {
		return entry.result
	}

	result := g.verifier.Verify(ctx, domain, dkimSelectors)
	if !result.CriticalPass() {
		return result
	}

	g.mu.Lock()
	g.cache[domain] = cacheEntry{result: result, checkedAt: time.Now()}
	g.mu.Unlock()

	return result
}
