// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/emersion/go-smtp"
)

func TestSMTPDKIMRotationRefreshesOpenSessions(t *testing.T) {
	const did, domain, ownershipID = "did:plc:rotate-owner", "rotate.example.com", "original-enrollment"
	oldKeys, err := GenerateDKIMKeys("old")
	if err != nil {
		t.Fatal(err)
	}
	newKeys, err := GenerateDKIMKeys("new")
	if err != nil {
		t.Fatal(err)
	}
	oldStored := mustDKIMStoredBytes(t, oldKeys)
	newStored := mustDKIMStoredBytes(t, newKeys)

	for _, scope := range []string{"domain", "account"} {
		t.Run(scope, func(t *testing.T) {
			current := oldStored
			resolver := goodDNSResolver(domain, newKeys.RSASelectorName())
			resolver.txt[newKeys.RSASelectorName()+"._domainkey."+domain] = []string{newKeys.RSADNSRecord()}
			resolver.txt[newKeys.EdSelectorName()+"._domainkey."+domain] = []string{newKeys.EdDNSRecord()}
			dnsMismatch := &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 5}, Message: "DKIM DNS records do not match"}
			var checkedSelector string
			var acceptedSelector string
			server := &SMTPServer{
				accountClassLookup: func(context.Context, string) (string, error) {
					return relaystore.AccountClassStandard, nil
				},
				lookupSigningKeys: func(_ context.Context, owner, name, enrollment string) (relaystore.DomainSigningKeys, error) {
					if owner != did || name != domain || enrollment != ownershipID {
						t.Fatalf("key lookup = (%q, %q, %q), want (%q, %q, %q)", owner, name, enrollment, did, domain, ownershipID)
					}
					return relaystore.DomainSigningKeys{Selector: current.Selector, RSA: slices.Clone(current.RSA), Ed: slices.Clone(current.Ed)}, nil
				},
				sendCheck: func(_ context.Context, member *AuthMember, _, _ string) error {
					keys := member.DKIMKeys
					checkedSelector = keys.Selector
					if !slices.Contains(resolver.txt[keys.RSASelectorName()+"._domainkey."+domain], keys.RSADNSRecord()) ||
						!slices.Contains(resolver.txt[keys.EdSelectorName()+"._domainkey."+domain], keys.EdDNSRecord()) {
						return dnsMismatch
					}
					return nil
				},
				onAccept: func(_ context.Context, member *AuthMember, _ string, _ []string, _ []byte) error {
					acceptedSelector = member.DKIMKeys.Selector
					if member.DKIMSelector != acceptedSelector {
						t.Fatalf("selector=%q, signing keys=%q", member.DKIMSelector, acceptedSelector)
					}
					return nil
				},
			}
			session := &smtpSession{server: server, sessionCtx: t.Context()}
			if scope == "account" {
				session.allDomainsKey = true
				session.authMember = &MemberWithDomains{DID: did}
				session.authDomains = []DomainInfo{{Domain: domain, OwnershipID: ownershipID, DKIMKeys: oldKeys, DKIMSelector: oldKeys.Selector}}
			} else {
				session.member = &AuthMember{DID: did, Domain: domain, ownershipID: ownershipID, DKIMKeys: oldKeys, DKIMSelector: oldKeys.Selector}
			}
			body := "From: sender@" + domain + "\r\n\r\nBody\r\n"
			send := func(want string) {
				t.Helper()
				if err := session.Data(strings.NewReader(body)); err != nil {
					t.Fatal(err)
				}
				if acceptedSelector != want {
					t.Fatalf("accepted selector = %q, want %q", acceptedSelector, want)
				}
				session.Reset()
			}
			if err := session.Mail("sender@"+domain, nil); err != nil {
				t.Fatal(err)
			}
			current = newStored
			if err := session.Rcpt("recipient@receiver.com", nil); err != nil {
				t.Fatal(err)
			}
			if checkedSelector != newKeys.Selector {
				t.Fatalf("checked selector = %q, want %q", checkedSelector, newKeys.Selector)
			}
			// Rollback restores the MAIL FROM keys, which RCPT TO did not check.
			current = oldStored
			if err := session.Data(strings.NewReader(body)); !errors.Is(err, dnsMismatch) {
				t.Fatalf("DATA after rollback = %v, want DKIM DNS mismatch", err)
			}
			if checkedSelector != oldKeys.Selector || acceptedSelector != "" {
				t.Fatalf("after rollback: checked %q, accepted %q", checkedSelector, acceptedSelector)
			}
			session.Reset()

			// The account-scoped DNS check must use the active selector.
			current = newStored
			server.SetDNSGate(NewDNSGate(DNSGateConfig{Verifier: dns.NewVerifier(resolver)}))
			if err := session.Mail("sender@"+domain, nil); err != nil {
				t.Fatal(err)
			}
			if err := session.Rcpt("recipient@receiver.com", nil); err != nil {
				t.Fatal(err)
			}
			send(newKeys.Selector)
		})
	}
}

func mustDKIMStoredBytes(t *testing.T, keys *DKIMKeys) relaystore.DomainSigningKeys {
	t.Helper()
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatalf("marshal Ed25519: %v", err)
	}
	return relaystore.DomainSigningKeys{Selector: keys.Selector, RSA: rsaBytes, Ed: edBytes}
}

// TestDKIMRotationSigningKeepsOldKeysUntilActivation proves the staged
// keypair does not affect signing, and that activation switches both
// signatures (RSA and Ed25519) to the new selectors.
func TestDKIMRotationSigningKeepsOldKeysUntilActivation(t *testing.T) {
	ctx := context.Background()
	store := setupIntegrationStore(t)

	did := "did:plc:rotationtestaaaaaaaaaa"
	domain := "rotate.example"
	now := time.Now().UTC()

	oldKeys, err := GenerateDKIMKeys("atmosold")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys old: %v", err)
	}
	oldStored := mustDKIMStoredBytes(t, oldKeys)

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now, DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("hash"),
		DKIMSelector: oldKeys.Selector, DKIMRSAPriv: oldStored.RSA, DKIMEdPriv: oldStored.Ed,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	enrollment, err := store.GetOwnedMemberDomain(ctx, did, domain)
	if err != nil || enrollment == nil || enrollment.OwnershipID == "" {
		t.Fatalf("load enrolled domain with ownership ID: %v", err)
	}

	newKeys, err := GenerateDKIMKeys("atmosnew")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys new: %v", err)
	}
	newStored := mustDKIMStoredBytes(t, newKeys)
	if err := store.StageDKIMRotation(ctx, did, domain, newStored); err != nil {
		t.Fatalf("StageDKIMRotation: %v", err)
	}

	var signed, checkedSelector string
	check := func(_ context.Context, member *AuthMember, _, _ string) error {
		checkedSelector = member.DKIMKeys.Selector
		return nil
	}
	srv := NewSMTPServer(SMTPConfig{LookupSigningKeys: store.GetOwnedMemberDomainSigningKeys}, nil, check, func(_ context.Context, member *AuthMember, _ string, _ []string, data []byte) error {
		message, err := NewDKIMSigner(member.DKIMKeys, member.Domain).Sign(strings.NewReader(string(data)))
		signed = string(message)
		return err
	})
	srv.SetAccountClassLookup(func(context.Context, string) (string, error) {
		return relaystore.AccountClassStandard, nil
	})
	domainSession := &smtpSession{
		server: srv, sessionCtx: ctx,
		member: &AuthMember{DID: did, Domain: domain, ownershipID: enrollment.OwnershipID, DKIMKeys: oldKeys, DKIMSelector: oldKeys.Selector},
	}
	accountSession := &smtpSession{
		server: srv, sessionCtx: ctx, allDomainsKey: true, authMember: &MemberWithDomains{DID: did},
		authDomains: []DomainInfo{{Domain: domain, OwnershipID: enrollment.OwnershipID, DKIMKeys: oldKeys, DKIMSelector: oldKeys.Selector}},
	}
	mailFrom := func(session *smtpSession, wantSelector string) {
		t.Helper()
		if err := session.Mail("alice@"+domain, nil); err != nil {
			t.Fatalf("MAIL FROM: %v", err)
		}
		if err := session.Rcpt("bob@example.test", nil); err != nil {
			t.Fatalf("RCPT TO: %v", err)
		}
		if checkedSelector != wantSelector {
			t.Fatalf("RCPT checked selector %q, want %q", checkedSelector, wantSelector)
		}
	}
	message := "From: alice@" + domain + "\r\nTo: bob@example.test\r\nSubject: Rotation\r\nDate: Mon, 01 Jan 2024 00:00:00 +0000\r\nMessage-ID: <rot1@" + domain + ">\r\n\r\nBody\r\n"
	send := func(session *smtpSession, wantSelector, otherSelector string) {
		t.Helper()
		if err := session.Data(strings.NewReader(message)); err != nil {
			t.Fatalf("DATA: %v", err)
		}
		if !strings.Contains(signed, "s="+wantSelector+"r;") || !strings.Contains(signed, "s="+wantSelector+"e;") || strings.Contains(signed, "s="+otherSelector) {
			t.Fatalf("DATA must sign with both %s selectors:\n%s", wantSelector, signed)
		}
		if checkedSelector != wantSelector {
			t.Fatalf("DATA signed with %q after checking %q", wantSelector, checkedSelector)
		}
	}

	sessions := []*smtpSession{domainSession, accountSession}
	for _, session := range sessions {
		mailFrom(session, oldKeys.Selector)
		send(session, oldKeys.Selector, newKeys.Selector)
		session.Reset()
		mailFrom(session, oldKeys.Selector)
	}
	if err := store.ActivateDKIMRotation(ctx, did, domain, newStored); err != nil {
		t.Fatalf("ActivateDKIMRotation: %v", err)
	}

	for _, session := range sessions {
		checkedSelector = oldKeys.Selector
		send(session, newKeys.Selector, oldKeys.Selector)
		session.Reset()
		mailFrom(session, newKeys.Selector)
		send(session, newKeys.Selector, oldKeys.Selector)
	}

	for _, session := range sessions {
		session.Reset()
		mailFrom(session, newKeys.Selector)
	}
	if err := relaystoretest.DeleteMemberDomain(ctx, store, did, domain); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("replacement hash"), CreatedAt: now.Add(time.Hour),
		DKIMSelector: oldKeys.Selector, DKIMRSAPriv: oldStored.RSA, DKIMEdPriv: oldStored.Ed,
	}); err != nil {
		t.Fatal(err)
	}
	// InsertMemberDomain uses a fixed legacy ownership ID. A new enrollment
	// has a new ID in both databases.
	if _, err := relaystoretest.Accounts(store).ExecContext(ctx, "UPDATE member_domains SET ownership_id = ? WHERE domain = ?", "replacement", domain); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SQLDB().ExecContext(ctx, "UPDATE domain_mail_state SET ownership_id = ? WHERE domain = ?", "replacement", domain); err != nil {
		t.Fatal(err)
	}
	for _, session := range sessions {
		var smtpErr *smtp.SMTPError
		if err := session.Data(strings.NewReader(message)); !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
			t.Errorf("DATA after re-enrollment (account key %t) = %v, want 550", session.allDomainsKey, err)
		}
		session.Reset()
		if err := session.Mail("alice@"+domain, nil); !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
			t.Errorf("MAIL FROM after re-enrollment (account key %t) = %v, want 550", session.allDomainsKey, err)
		}
	}
}
