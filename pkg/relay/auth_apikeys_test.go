// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

// mustHash is a test helper: bcrypt the plaintext via the production hasher.
func mustHash(t *testing.T, plaintext string) []byte {
	t.Helper()
	h, err := HashAPIKey(plaintext)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}
	return h
}

// TestMatchAPIKey_APIKeysCheckedFirst confirms an api_keys match wins and
// carries the key id + scope, even when a (different) legacy per-domain hash
// is also present.
func TestMatchAPIKey_APIKeysCheckedFirst(t *testing.T) {
	m := &MemberWithDomains{
		Domains: []DomainInfo{{Domain: "a.test", APIKeyHash: mustHash(t, "legacy-a")}},
		APIKeys: []APIKeyAuth{{ID: "ak_1", Hash: mustHash(t, "scoped-a"), ScopeDomain: "a.test"}},
	}
	got, ok := m.MatchAPIKey("scoped-a")
	if !ok {
		t.Fatal("expected match")
	}
	if got.KeyID != "ak_1" || got.ScopeDomain != "a.test" || got.AllDomains {
		t.Errorf("match = %+v, want KeyID=ak_1 ScopeDomain=a.test AllDomains=false", got)
	}
}

// TestMatchAPIKey_AllDomainsScope confirms an empty scope_domain resolves to
// AllDomains.
func TestMatchAPIKey_AllDomainsScope(t *testing.T) {
	m := &MemberWithDomains{
		APIKeys: []APIKeyAuth{{ID: "ak_all", Hash: mustHash(t, "all-key"), ScopeDomain: ""}},
	}
	got, ok := m.MatchAPIKey("all-key")
	if !ok {
		t.Fatal("expected match")
	}
	if !got.AllDomains || got.ScopeDomain != "" || got.KeyID != "ak_all" {
		t.Errorf("match = %+v, want AllDomains=true ScopeDomain='' KeyID=ak_all", got)
	}
	if !got.PermitsDomain("anything.test") {
		t.Error("all-domains match should permit any domain")
	}
}

// TestMatchAPIKey_LegacyFallback confirms a key present only on the per-domain
// hash (no api_keys row) still matches, domain-scoped, with KeyID == "".
func TestMatchAPIKey_LegacyFallback(t *testing.T) {
	m := &MemberWithDomains{
		Domains: []DomainInfo{
			{Domain: "a.test", APIKeyHash: mustHash(t, "legacy-a")},
			{Domain: "b.test", APIKeyHash: mustHash(t, "legacy-b")},
		},
		APIKeys: []APIKeyAuth{{ID: "ak_other", Hash: mustHash(t, "unrelated"), ScopeDomain: "a.test"}},
	}
	got, ok := m.MatchAPIKey("legacy-b")
	if !ok {
		t.Fatal("expected fallback match")
	}
	if got.KeyID != "" || got.ScopeDomain != "b.test" || got.AllDomains {
		t.Errorf("match = %+v, want KeyID='' ScopeDomain=b.test AllDomains=false", got)
	}
}

// TestMatchAPIKey_NoMatch confirms a wrong key matches nothing.
func TestMatchAPIKey_NoMatch(t *testing.T) {
	m := &MemberWithDomains{
		Domains: []DomainInfo{{Domain: "a.test", APIKeyHash: mustHash(t, "legacy-a")}},
		APIKeys: []APIKeyAuth{{ID: "ak_1", Hash: mustHash(t, "scoped-a"), ScopeDomain: "a.test"}},
	}
	if _, ok := m.MatchAPIKey("nope"); ok {
		t.Error("wrong key should not match")
	}
}

// TestAPIKeyMatch_PermitsDomain pins the scope gate used by every send path:
// a domain-scoped match permits ONLY its exact domain (case-insensitive);
// an all-domains match permits everything.
func TestAPIKeyMatch_PermitsDomain(t *testing.T) {
	scoped := APIKeyMatch{ScopeDomain: "a.test"}
	if !scoped.PermitsDomain("A.TEST") {
		t.Error("scoped match should permit its own domain case-insensitively")
	}
	if scoped.PermitsDomain("b.test") {
		t.Error("scoped match must NOT permit a sibling domain (privilege escalation)")
	}
	all := APIKeyMatch{AllDomains: true}
	if !all.PermitsDomain("b.test") {
		t.Error("all-domains match should permit any domain")
	}
}
