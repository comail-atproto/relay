// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

func TestRelayDomainMailState(t *testing.T) {
	ctx := t.Context()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	const did, domain, selector = "did:plc:mail-state", "example.org", "test"
	s := testStoreWithPIIKey(t)
	if err := s.EnrollVerifiedMember(ctx, &Member{DID: did, Status: StatusActive},
		&MemberDomain{DID: did, Domain: domain, APIKeyHash: []byte{1}, DKIMRSAPriv: []byte{2},
			DKIMEdPriv: encoded, DKIMSelector: selector, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	_, got, err := s.GetMemberByDomain(ctx, domain)
	if err != nil || got == nil {
		t.Fatalf("signing lookup: %v", err)
	}
	ownedSelector, err := s.GetOwnedMemberDomainSelector(ctx, did, domain)
	if err != nil || ownedSelector != selector {
		t.Fatalf("account selector = %q, %v", ownedSelector, err)
	}

	key, err := x509.ParsePKCS8PrivateKey(got.DKIMEdPriv)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(ed25519.PrivateKey)
	var signed bytes.Buffer
	mail := strings.NewReader("From: ops@example.org\r\nSubject: test\r\n\r\nMail state\r\n")
	if err := dkim.Sign(&signed, mail, &dkim.SignOptions{Domain: got.Domain, Selector: got.DKIMSelector, Signer: signer}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(signed.Bytes(), []byte("s="+selector)) || !signer.Public().(ed25519.PublicKey).Equal(public) {
		t.Fatal("signing used a different key or selector")
	}
	var keyBytes int
	if err := s.db.QueryRow(`SELECT length(dkim_rsa_privkey) + length(dkim_ed_privkey) FROM member_domains WHERE domain = ?`, domain).Scan(&keyBytes); err != nil || keyBytes != 0 {
		t.Errorf("account row contains %d private key bytes, err=%v", keyBytes, err)
	}

	if err := s.PauseDomain(ctx, domain, "test hold"); err != nil {
		t.Fatal(err)
	}
	var accountPause string
	if err := s.db.QueryRow(`SELECT paused_at FROM member_domains WHERE domain = ?`, domain).Scan(&accountPause); err != nil || accountPause != "" {
		t.Errorf("account pause = %q, %v", accountPause, err)
	}

	if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM domain_mail_state WHERE domain = ?`, domain).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("domain deletion left %d Relay rows, err=%v", rows, err)
	}
}

func TestRelayUsageStaysOutOfAccountRows(t *testing.T) {
	for _, mode := range []string{"admin", "erasure"} {
		t.Run(mode, func(t *testing.T) { testRelayUsage(t, mode == "erasure") })
	}
}

func testRelayUsage(t *testing.T, erasure bool) {
	t.Helper()
	s := testStore(t)
	ctx := t.Context()
	const did, domain = "did:plc:relay-usage", "relay-usage.example"
	insertTestMemberWithDomain(t, s, did, domain)
	if err := s.InsertAPIKey(ctx, &APIKey{ID: "usage", MemberDID: did, KeyHash: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	alias, err := s.CreateAlias(ctx, did, "ops", domain, "ops@example.net")
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{s.IncrementSendCount(ctx, did), s.SetMemberWarmingOverride(ctx, did, "warmed"),
		s.SetDomainWarmingOverride(ctx, did, domain, "warming"), s.AdvanceDomainWarming(ctx, did, domain, "ramp"),
		s.SetWarmupEligible(ctx, domain, false), s.UpdateDomainAPIKeyLastUsed(ctx, domain),
		s.UpdateAPIKeyLastUsed(ctx, "usage"), s.IncrementAliasBounce(ctx, alias.ID), s.TouchAliasForwarded(ctx, alias.ID)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	keys, err := s.ListAPIKeys(ctx, did)
	if err != nil || len(keys) != 1 || keys[0].LastUsedAt.IsZero() {
		t.Fatalf("key stamp missing: %+v, %v", keys, err)
	}
	a, err := s.UpdateAliasTarget(ctx, did, alias.ID, "new@example.net")
	if err != nil || a.BounceCount != 1 || a.LastForwardedAt.IsZero() {
		t.Fatalf("alias history missing: %+v, %v", a, err)
	}
	m, err := s.GetMember(ctx, did)
	if err != nil || m == nil || m.SendCount != 1 || m.WarmingOverride != "warmed" {
		t.Fatalf("member mail state missing: %+v, %v", m, err)
	}
	d, err := s.GetMemberDomain(ctx, domain)
	if err != nil || d == nil || d.LastUsedAt.IsZero() || d.WarmingOverride != "warming" || d.WarmingPhase != "ramp" || d.WarmStartAt.IsZero() {
		t.Fatalf("domain mail state missing: %v", err)
	}
	var clean bool
	if err := s.db.QueryRow(`SELECT send_count = 0 AND members.warming_override = '' AND last_used_at = ''
		AND bounce_count = 0 AND last_forwarded_at IS NULL AND member_domains.api_key_last_used_at = ''
		AND member_domains.warming_override = '' AND warming_phase = '' AND warm_start_at = '' AND warmup_eligible = 1
		FROM members JOIN api_keys ON member_did = members.did JOIN email_aliases ON email_aliases.did = members.did
		JOIN member_domains ON member_domains.did = members.did WHERE members.did = ?`, did).Scan(&clean); err != nil || !clean {
		t.Errorf("usage changed account columns: %v", err)
	}
	remove := s.DeleteMember
	if erasure {
		remove = s.DeleteMemberOwnership
	}
	if err := remove(ctx, did); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM member_mail_state) + (SELECT COUNT(*) FROM domain_mail_state)
		+ (SELECT COUNT(*) FROM api_key_mail_state) + (SELECT COUNT(*) FROM alias_mail_state)`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("member deletion left %d Relay rows, err=%v", rows, err)
	}
}
