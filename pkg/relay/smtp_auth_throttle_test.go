// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	gosmtp "net/smtp"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestSMTPAuth_FailureThrottle_EngagesPerIP proves the per-source-IP
// AUTH-failure throttle is actually wired into the SMTP AUTH path: after the
// configured number of failures from one IP, further AUTH attempts are
// temp-failed (454) before the credential is even evaluated.
func TestSMTPAuth_FailureThrottle_EngagesPerIP(t *testing.T) {
	hash, _ := HashAPIKey("atmos_correctkey")
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    did,
			Status: relaystore.StatusActive,
			Domains: []DomainInfo{{
				Domain:     "example.com",
				APIKeyHash: hash,
			}},
		}, nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	tryBadAuth := func() error {
		c, err := gosmtp.Dial(addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		auth := gosmtp.PlainAuth("", "did:plc:testuser", "atmos_wrongkey", "127.0.0.1")
		return c.Auth(auth)
	}

	// Burn through the failure budget (AuthFailureLimit). Every one of these
	// is a genuine 535 bad-key failure.
	for i := 0; i < AuthFailureLimit; i++ {
		if err := tryBadAuth(); err == nil {
			t.Fatalf("attempt %d: expected bad-key auth error", i+1)
		}
	}

	// The next attempt must be refused by the throttle with a 454 transient
	// error, distinguishable from the 535 credential rejection above.
	err := tryBadAuth()
	if err == nil {
		t.Fatal("expected throttled auth error once the failure budget is exhausted")
	}
	if !strings.Contains(err.Error(), "454") &&
		!strings.Contains(strings.ToLower(err.Error()), "too many failed") {
		t.Fatalf("expected a 454 throttle error, got: %v", err)
	}
}

// TestSMTPAuth_FailureThrottle_SuccessResets verifies a correct credential
// clears the IP's failure history, so a client that mistyped its key a few
// times isn't locked out after it finally authenticates.
func TestSMTPAuth_FailureThrottle_SuccessResets(t *testing.T) {
	apiKey := "atmos_correctkey"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		if did == "did:plc:testuser" {
			return &MemberWithDomains{
				DID:    "did:plc:testuser",
				Status: relaystore.StatusActive,
				Domains: []DomainInfo{{
					Domain:     "example.com",
					APIKeyHash: hash,
				}},
			}, nil
		}
		return nil, nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	dialAuth := func(key string) error {
		c, err := gosmtp.Dial(addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		return c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", key, "127.0.0.1"))
	}

	// A few failures, but stay strictly under the limit.
	for i := 0; i < AuthFailureLimit-2; i++ {
		if err := dialAuth("atmos_wrongkey"); err == nil {
			t.Fatalf("attempt %d: expected bad-key auth error", i+1)
		}
	}

	// A correct AUTH succeeds and resets the IP's failure history.
	if err := dialAuth(apiKey); err != nil {
		t.Fatalf("correct auth should succeed: %v", err)
	}

	// Because the history was reset, we again get a full budget of genuine
	// 535 failures rather than being throttled immediately.
	for i := 0; i < AuthFailureLimit; i++ {
		err := dialAuth("atmos_wrongkey")
		if err == nil {
			t.Fatalf("post-reset attempt %d: expected bad-key auth error", i+1)
		}
		if strings.Contains(err.Error(), "454") {
			t.Fatalf("post-reset attempt %d was throttled (454) — reset did not clear history: %v", i+1, err)
		}
	}
}
