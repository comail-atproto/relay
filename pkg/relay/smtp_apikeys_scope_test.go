// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// SMTP-side scope enforcement for the decoupled api_keys model (chainlink
// #350). The HTTP /v1/send path is covered in cmd/relay; these pin the SMTP
// AUTH + MAIL FROM behavior:
//   - a domain-scoped key pins the session to its one domain and rejects a
//     MAIL FROM on a sibling domain the account also owns (privilege
//     escalation gate),
//   - an account-scoped (all-domains) key cannot pin a domain at AUTH, so it
//     resolves the sending domain at each MAIL FROM (and re-resolves after
//     RSET), accepting any owned domain and rejecting unowned ones.

import (
	"context"
	"fmt"
	gosmtp "net/smtp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	serverSMTP "github.com/emersion/go-smtp"
)

// newAPIKeyLookup mirrors the production cmd/relay Lookup for the api_keys
// model: DID lookup returns all owned domains plus the member's non-revoked
// api_keys projected into APIKeyAuth.
func newAPIKeyLookup(store *relaystore.Store) MemberLookupFunc {
	return func(ctx context.Context, identifier string) (*MemberWithDomains, error) {
		member, domains, err := store.GetMemberWithDomains(ctx, identifier)
		if err != nil || member == nil {
			return nil, err
		}
		domainInfos := make([]DomainInfo, len(domains))
		for i, d := range domains {
			domainInfos[i] = DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash, DKIMSelector: d.DKIMSelector}
		}
		active, err := store.ListActiveAPIKeys(ctx, member.DID)
		if err != nil {
			return nil, err
		}
		apiKeys := make([]APIKeyAuth, len(active))
		for i, k := range active {
			apiKeys[i] = APIKeyAuth{ID: k.ID, Hash: k.KeyHash, ScopeDomain: k.ScopeDomain}
		}
		return &MemberWithDomains{
			DID: member.DID, Status: member.Status, SendCount: member.SendCount,
			HourlyLimit: member.HourlyLimit, DailyLimit: member.DailyLimit,
			CreatedAt: member.CreatedAt, Domains: domainInfos, APIKeys: apiKeys,
		}, nil
	}
}

func seedTwoDomainMember(t *testing.T, store *relaystore.Store, did, domainA, domainB string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	for _, d := range []string{domainA, domainB} {
		junk, _ := HashAPIKey("junk-" + d)
		if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
			Domain: d, DID: did, APIKeyHash: junk,
			DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "sel", CreatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMemberDomain(%s): %v", d, err)
		}
	}
}

func seedKey(t *testing.T, store *relaystore.Store, did, scopeDomain, plaintext string) {
	t.Helper()
	hash, _ := HashAPIKey(plaintext)
	id, _ := relaystore.NewAPIKeyID()
	if err := relaystoretest.InsertAPIKey(context.Background(), store, &relaystore.APIKey{
		ID: id, MemberDID: did, KeyHash: hash, ScopeDomain: scopeDomain, Name: "k",
	}); err != nil {
		t.Fatalf("InsertAPIKey: %v", err)
	}
}

func TestSMTPAuth_DomainScopedKey_RejectsCrossDomainMailFrom(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const did = "did:plc:smtpscopeddomainkeytest0"
	const domainA, domainB = "alpha.test", "beta.test"
	seedTwoDomainMember(t, store, did, domainA, domainB)
	const keyB = "atmos_scoped_to_beta_key"
	seedKey(t, store, did, domainB, keyB)

	_, addr, cleanup := testSMTPServer(t, newAPIKeyLookup(store), nil, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	if err := c.Auth(gosmtp.PlainAuth("", did, keyB, "127.0.0.1")); err != nil {
		t.Fatalf("auth with beta-scoped key: %v", err)
	}
	// MAIL FROM beta (in scope) accepted.
	if err := c.Mail(fmt.Sprintf("ok@%s", domainB)); err != nil {
		t.Fatalf("MAIL FROM scoped domain %s: %v", domainB, err)
	}
	c.Reset()
	// MAIL FROM alpha (owned but OUT of the key's scope) MUST be rejected.
	if err := c.Mail(fmt.Sprintf("bad@%s", domainA)); err == nil {
		t.Fatalf("MAIL FROM %s accepted but key is scoped to %s — privilege escalation", domainA, domainB)
	}
}

func TestSMTPAuth_AllDomainsKey_ResolvesDomainAtMailFrom(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const did = "did:plc:smtpalldomainskeytest00"
	const domainA, domainB = "alpha.test", "beta.test"
	seedTwoDomainMember(t, store, did, domainA, domainB)
	const keyAll = "atmos_all_domains_key"
	seedKey(t, store, did, "", keyAll)

	_, addr, cleanup := testSMTPServer(t, newAPIKeyLookup(store), nil, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	if err := c.Auth(gosmtp.PlainAuth("", did, keyAll, "127.0.0.1")); err != nil {
		t.Fatalf("auth with all-domains key: %v", err)
	}
	// An all-domains key sends from ANY owned domain; resolution happens per
	// MAIL FROM, and re-resolves after RSET.
	if err := c.Mail(fmt.Sprintf("x@%s", domainA)); err != nil {
		t.Fatalf("MAIL FROM owned %s: %v", domainA, err)
	}
	c.Reset()
	if err := c.Mail(fmt.Sprintf("y@%s", domainB)); err != nil {
		t.Fatalf("MAIL FROM owned %s after RSET: %v", domainB, err)
	}
	c.Reset()
	// An unowned domain must still be rejected — all-domains is bounded to
	// the account's domains, not a wildcard.
	if err := c.Mail("z@not-owned.test"); err == nil {
		t.Fatal("MAIL FROM unowned domain accepted — all-domains must stay bounded to owned domains")
	}
}

func TestSMTPFinalAcceptanceRejectsDomainRemovedFromAuthenticatedSession(t *testing.T) {
	for _, keyScope := range []string{"domain-pinned", "all-domains"} {
		for _, mutation := range []string{"deleted", "reassigned"} {
			t.Run(keyScope+"/"+mutation, func(t *testing.T) {
				store, err := preparedRelayStore(t)
				if err != nil {
					t.Fatalf("relaystore.New: %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				const did = "did:plc:smtpstalesessiontest00"
				const domain = "stale-session.test"
				const sibling = "stale-session-sibling.test"
				const key = "atmos_stale_session_key"
				seedTwoDomainMember(t, store, did, domain, sibling)
				scopeDomain := domain
				if keyScope == "all-domains" {
					scopeDomain = ""
				}
				seedKey(t, store, did, scopeDomain, key)

				var accepted atomic.Bool
				accept := func(ctx context.Context, member *AuthMember, _ string, _ []string, _ []byte) error {
					policy, err := store.GetMemberPolicyContext(ctx, member.DID, member.Domain)
					if err != nil {
						return err
					}
					if !policy.DomainOwned {
						return &serverSMTP.SMTPError{
							Code: 550, EnhancedCode: serverSMTP.EnhancedCode{5, 7, 1},
							Message: "sending domain is not authorized for this account",
						}
					}
					accepted.Store(true)
					return nil
				}
				_, addr, cleanup := testSMTPServer(t, newAPIKeyLookup(store), nil, accept)
				defer cleanup()

				c, err := gosmtp.Dial(addr)
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				defer c.Close()
				if err := c.Auth(gosmtp.PlainAuth("", did, key, "127.0.0.1")); err != nil {
					t.Fatalf("auth: %v", err)
				}
				if err := c.Mail("sender@" + domain); err != nil {
					t.Fatalf("MAIL FROM: %v", err)
				}
				if err := c.Rcpt("recipient@example.test"); err != nil {
					t.Fatalf("RCPT TO: %v", err)
				}

				// The authenticated session and its materialized AuthMember remain
				// alive while ownership changes underneath them.
				if err := relaystoretest.DeleteMemberDomain(t.Context(), store, did, domain); err != nil {
					t.Fatalf("DeleteMemberDomain: %v", err)
				}
				if mutation == "reassigned" {
					const newDID = "did:plc:smtpnewdomainowner0000"
					now := time.Now().UTC()
					if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
						DID: newDID, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000,
						CreatedAt: now, UpdatedAt: now,
					}); err != nil {
						t.Fatalf("InsertMember(new owner): %v", err)
					}
					if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
						DID: newDID, Domain: domain, APIKeyHash: []byte("new-owner-hash"),
						DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector", CreatedAt: now,
					}); err != nil {
						t.Fatalf("InsertMemberDomain(new owner): %v", err)
					}
				}

				w, err := c.Data()
				if err != nil {
					t.Fatalf("DATA command: %v", err)
				}
				if _, err := fmt.Fprintf(w, "From: sender@%s\r\nTo: recipient@example.test\r\nSubject: stale\r\n\r\nbody\r\n", domain); err != nil {
					t.Fatalf("write DATA: %v", err)
				}
				if err := w.Close(); err == nil {
					t.Fatal("stale authenticated session sent after domain ownership changed")
				}
				if accepted.Load() {
					t.Fatal("final acceptance callback admitted stale domain ownership")
				}
			})
		}
	}
}
