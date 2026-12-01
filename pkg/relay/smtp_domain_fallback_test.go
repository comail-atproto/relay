// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Regression test pinning the SMTP domain-fallback auth scope from
// cmd/relay/main.go:241-313 (memberLookup closure) combined with the
// MAIL FROM domain check at smtp.go:285-307.
//
// Context (audit finding #166): when an SMTP client authenticates with
// `username=<domain>` (domain-based fallback — used by nodemailer and
// other clients that can't round-trip percent-encoded DIDs in URL
// userinfo), the resulting session MUST be scoped to the ONE matching
// domain. Even if the same DID owns additional registered domains, the
// domain-based auth path must not expose them: a subsequent MAIL FROM
// for a sibling domain under the same DID must be rejected.
//
// This pins the current-correct behavior so a future refactor of
// memberLookup (e.g. "return all domains on fallback") can't silently
// regress the scope invariant. The underlying store does expose all
// domains for a DID (GetMemberWithDomains); the fallback path relies
// on GetMemberByDomain returning only the one matching domain, then
// constructing MemberWithDomains with that single-element slice.
//
// If this test fails, do NOT edit production code to make it pass —
// escalate as a fresh CRIT. The audit documented the current code as
// correct; a failing test means either (a) the fallback was broadened,
// or (b) this test's harness diverges from the real memberLookup.

import (
	"context"
	"fmt"
	gosmtp "net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// newDomainFallbackLookup returns a MemberLookupFunc that mirrors the
// fallback logic in cmd/relay/main.go:memberLookup. Keeping a faithful
// replica in the test is deliberate: the test pins the main.go behavior
// without requiring a refactor to expose the closure.
//
// The key invariant being pinned:
//   - Lookup by domain (fallback path) populates Domains with ONLY the
//     matched MemberDomain, even if the DID owns additional domains.
//   - Lookup by DID (primary path) populates Domains with ALL of them.
func newDomainFallbackLookup(store *relaystore.Store) MemberLookupFunc {
	return func(ctx context.Context, identifier string) (*MemberWithDomains, error) {
		member, domains, err := store.GetMemberWithDomains(ctx, identifier)
		if err != nil {
			return nil, err
		}

		// Fallback path — identifier is not a DID, try domain lookup. Scope
		// the session to the ONE matched domain (this is the invariant under
		// test).
		if member == nil && !strings.HasPrefix(identifier, "did:") {
			m, d, err := store.GetMemberByDomain(ctx, identifier)
			if err != nil {
				return nil, err
			}
			if m != nil {
				member = m
				domains = []relaystore.MemberDomain{*d}
			}
		}

		if member == nil {
			return nil, nil
		}

		domainInfos := make([]DomainInfo, len(domains))
		for i, d := range domains {
			domainInfos[i] = DomainInfo{
				Domain:       d.Domain,
				APIKeyHash:   d.APIKeyHash,
				DKIMSelector: d.DKIMSelector,
			}
		}

		return &MemberWithDomains{
			DID:         member.DID,
			Status:      member.Status,
			SendCount:   member.SendCount,
			HourlyLimit: member.HourlyLimit,
			DailyLimit:  member.DailyLimit,
			CreatedAt:   member.CreatedAt,
			Domains:     domainInfos,
		}, nil
	}
}

// insertMemberTwoDomains creates a single DID (alice) that owns two
// domains with DISTINCT API keys. The domain-fallback path must select
// only the one whose username matches; the second domain must not be
// accessible from the resulting session.
func insertMemberTwoDomains(
	t *testing.T,
	store *relaystore.Store,
	did, domainA, keyA, domainB, keyB string,
) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMember %s: %v", did, err)
	}

	hashA, err := HashAPIKey(keyA)
	if err != nil {
		t.Fatalf("HashAPIKey A: %v", err)
	}
	hashB, err := HashAPIKey(keyB)
	if err != nil {
		t.Fatalf("HashAPIKey B: %v", err)
	}

	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain:       domainA,
		DID:          did,
		APIKeyHash:   hashA,
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "selA",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain %s: %v", domainA, err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain:       domainB,
		DID:          did,
		APIKeyHash:   hashB,
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "selB",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain %s: %v", domainB, err)
	}
}

func TestSMTPAuth_DomainFallback_ScopesToMatchingDomainOnly(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const (
		did     = "did:plc:aliceowneroftwodomains"
		domainA = "alice.com"
		keyA    = "atmos_alice_com_key"
		domainB = "alice.net"
		keyB    = "atmos_alice_net_key"
	)
	insertMemberTwoDomains(t, store, did, domainA, keyA, domainB, keyB)

	lookup := newDomainFallbackLookup(store)

	// Sanity: lookup by alice.com returns ONLY the alice.com domain entry.
	// This is the invariant: domain-based fallback must not widen scope.
	mwd, err := lookup(context.Background(), domainA)
	if err != nil {
		t.Fatalf("lookup by %s: %v", domainA, err)
	}
	if mwd == nil {
		t.Fatalf("lookup by %s returned nil", domainA)
	}
	if len(mwd.Domains) != 1 {
		t.Fatalf("fallback lookup by %s returned %d domains, want 1 (scope must be one matched domain)",
			domainA, len(mwd.Domains))
	}
	if mwd.Domains[0].Domain != domainA {
		t.Fatalf("fallback lookup by %s returned domain %q, want %q",
			domainA, mwd.Domains[0].Domain, domainA)
	}
	if mwd.DID != did {
		t.Errorf("fallback lookup DID = %q, want %q", mwd.DID, did)
	}

	// Cross-check: direct DID lookup returns BOTH domains (we're not
	// testing a store bug — the fallback path narrowing is the point).
	fullMwd, err := lookup(context.Background(), did)
	if err != nil {
		t.Fatalf("lookup by did: %v", err)
	}
	if fullMwd == nil || len(fullMwd.Domains) != 2 {
		t.Fatalf("DID-path lookup should return both domains; got %v",
			fullMwd)
	}

	// --- End-to-end: SMTP session scoped to alice.com rejects alice.net MAIL FROM ---

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	// Authenticate using DOMAIN as username (fallback path). Clients like
	// nodemailer use this shape when the DID contains colons that break
	// URL userinfo encoding.
	auth := gosmtp.PlainAuth("", domainA, keyA, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("auth as domain=%s: %v", domainA, err)
	}

	// MAIL FROM with the authenticated domain must succeed.
	if err := c.Mail(fmt.Sprintf("ok@%s", domainA)); err != nil {
		t.Fatalf("MAIL FROM same-domain (%s): %v", domainA, err)
	}
	c.Reset()

	// MAIL FROM with a sibling domain owned by the SAME DID must be REJECTED.
	// This is the critical assertion — a broadened fallback would allow this.
	if err := c.Mail(fmt.Sprintf("bad@%s", domainB)); err == nil {
		t.Fatalf("MAIL FROM %s accepted but session was scoped to %s — scope invariant violated",
			domainB, domainA)
	}
}

// TestSMTPAuth_DomainFallback_WrongKeyForDomain is a companion to the
// scope test above: authenticating with domainA's username but
// domainB's API key must fail (the key hash lives under domainB, and
// the fallback lookup scoped to domainA has only domainA's hash
// available to match).
//
// Pinning this behavior prevents a regression where the fallback path
// accidentally tries other domains' hashes (e.g. if someone reverts
// to "lookup returns all domains for this DID" on fallback).
func TestSMTPAuth_DomainFallback_WrongKeyForDomain(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const (
		did     = "did:plc:aliceowneroftwodomains"
		domainA = "alice.com"
		keyA    = "atmos_alice_com_key"
		domainB = "alice.net"
		keyB    = "atmos_alice_net_key"
	)
	insertMemberTwoDomains(t, store, did, domainA, keyA, domainB, keyB)

	lookup := newDomainFallbackLookup(store)

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	// username=alice.com but password=keyB (the alice.net key). Auth must
	// fail — the fallback lookup only exposed keyA's hash.
	auth := gosmtp.PlainAuth("", domainA, keyB, "127.0.0.1")
	if err := c.Auth(auth); err == nil {
		t.Fatal("auth succeeded with sibling-domain key — fallback scope must not cross domains")
	}
}
