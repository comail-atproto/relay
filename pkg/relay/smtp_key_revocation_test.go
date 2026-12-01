// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	gosmtp "net/smtp"
	"sync"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// keyStore stands in for the member store: every SMTP sign-in reloads the
// member's current, non-revoked keys from it, as the real lookup does.
type keyStore struct {
	mu         sync.Mutex
	keys       []APIKeyAuth
	domainHash []byte
}

func (s *keyStore) lookup(_ context.Context, did string) (*MemberWithDomains, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &MemberWithDomains{
		DID:     did,
		Status:  relaystore.StatusActive,
		APIKeys: append([]APIKeyAuth(nil), s.keys...),
		Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: append([]byte(nil), s.domainHash...)}},
	}, nil
}

func (s *keyStore) set(keys []APIKeyAuth, domainHash []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys, s.domainHash = keys, domainHash
}

func newTestAPIKey(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashAPIKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, hash
}

func smtpSignIn(t *testing.T, addr, key string) error {
	t.Helper()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	return c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", key, "127.0.0.1"))
}

// A key that signed in moments ago is remembered, but revoking it must still
// stop the very next SMTP sign-in, and the member's other key keeps working.
func TestSMTPAuthRevokedKeyStopsAtOnceAfterRememberedSignIn(t *testing.T) {
	doomed, doomedHash := newTestAPIKey(t)
	kept, keptHash := newTestAPIKey(t)
	store := &keyStore{}
	store.set([]APIKeyAuth{{ID: "doomed", Hash: doomedHash, ScopeDomain: "example.com"}, {ID: "kept", Hash: keptHash}}, nil)
	_, addr, cleanup := testSMTPServer(t, store.lookup, nil, nil)
	defer cleanup()

	for range 2 {
		if err := smtpSignIn(t, addr, doomed); err != nil {
			t.Fatalf("sign-in before revocation: %v", err)
		}
	}
	if !verifiedKeys.has(doomed, doomedHash) {
		t.Fatal("key was not remembered after signing in")
	}
	store.set([]APIKeyAuth{{ID: "kept", Hash: keptHash}}, nil)
	if err := smtpSignIn(t, addr, doomed); err == nil {
		t.Fatal("revoked key still signed in")
	}
	if err := smtpSignIn(t, addr, kept); err != nil {
		t.Fatalf("the member's other key stopped working: %v", err)
	}
}

// Rotating a key (revoke the old one, add a new one) stops the old key at
// once and lets the new one in, even with the old key remembered.
func TestSMTPAuthRotatedKeyOldStopsNewWorks(t *testing.T) {
	old, oldHash := newTestAPIKey(t)
	fresh, freshHash := newTestAPIKey(t)
	store := &keyStore{}
	store.set([]APIKeyAuth{{ID: "old", Hash: oldHash}}, nil)
	_, addr, cleanup := testSMTPServer(t, store.lookup, nil, nil)
	defer cleanup()

	if err := smtpSignIn(t, addr, old); err != nil {
		t.Fatalf("sign-in before rotation: %v", err)
	}
	store.set([]APIKeyAuth{{ID: "new", Hash: freshHash}}, nil)
	if err := smtpSignIn(t, addr, old); err == nil {
		t.Fatal("old key still signed in after rotation")
	}
	if err := smtpSignIn(t, addr, fresh); err != nil {
		t.Fatalf("new key did not sign in: %v", err)
	}
}

// The legacy per-domain key goes through the same memory. Replacing the
// domain's key must stop the old one at once.
func TestSMTPAuthReplacedDomainKeyStopsAtOnce(t *testing.T) {
	old, oldHash := newTestAPIKey(t)
	fresh, freshHash := newTestAPIKey(t)
	store := &keyStore{}
	store.set(nil, oldHash)
	_, addr, cleanup := testSMTPServer(t, store.lookup, nil, nil)
	defer cleanup()

	if err := smtpSignIn(t, addr, old); err != nil {
		t.Fatalf("domain key sign-in: %v", err)
	}
	store.set(nil, freshHash)
	if err := smtpSignIn(t, addr, old); err == nil {
		t.Fatal("replaced domain key still signed in")
	}
	if err := smtpSignIn(t, addr, fresh); err != nil {
		t.Fatalf("new domain key did not sign in: %v", err)
	}
}

// A remembered key takes its scope from the stored key on every sign-in, so
// narrowing a key's scope applies at once.
func TestMatchAPIKeyRememberedKeyUsesCurrentScope(t *testing.T) {
	key, hash := newTestAPIKey(t)
	member := &MemberWithDomains{APIKeys: []APIKeyAuth{{ID: "k", Hash: hash}}}
	if got, ok := member.MatchAPIKey(key); !ok || !got.AllDomains {
		t.Fatalf("first match = %+v, %v", got, ok)
	}
	member.APIKeys[0].ScopeDomain = "one.example"
	got, ok := member.MatchAPIKey(key)
	if !ok || got.AllDomains || got.ScopeDomain != "one.example" {
		t.Fatalf("match after narrowing = %+v, %v; want scope one.example", got, ok)
	}
}
