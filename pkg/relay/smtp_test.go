// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	gosmtp "net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	serverSMTP "github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
)

// testSMTPServer starts an SMTP server on a random port with insecure TLS for testing.
// Returns the server, address, and a cleanup function.
func testSMTPServer(t *testing.T, lookup MemberLookupFunc, check SendCheckFunc, accept OnAcceptFunc) (*SMTPServer, string, func()) {
	return testSMTPServerWithMemberStatusBase(t, lookup, check, accept, "")
}

func testSMTPServerWithMemberStatusBase(t *testing.T, lookup MemberLookupFunc, check SendCheckFunc, accept OnAcceptFunc, memberStatusBaseURL string) (*SMTPServer, string, func()) {
	t.Helper()

	// Generate self-signed cert for testing at runtime
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generate test cert: %v", err)
	}

	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewSMTPServer(SMTPConfig{
		ListenAddr:          addr,
		Domain:              "relay.test",
		MemberStatusBaseURL: memberStatusBaseURL,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
		MaxMsgSize: 1024 * 1024,
	}, lookup, check, accept)

	// Allow insecure auth for tests (no real TLS handshake in test)
	srv.server.AllowInsecureAuth = true

	addr, stop := startTestSMTP(t, ln, srv.ServeListener, srv.Close)
	return srv, addr, stop
}

func TestSMTPAuthSuccess(t *testing.T) {
	apiKey := "atmos_testkey123"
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

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("auth: %v", err)
	}
}

func TestSMTPRcptRejectsExampleDomainForEveryRecipient(t *testing.T) {
	checks := 0
	s := &smtpSession{
		member: &AuthMember{
			DID:    "did:plc:recipientdomaintest",
			Domain: "member.example",
		},
		from:       "sender@member.example",
		sessionCtx: context.Background(),
		server: &SMTPServer{
			metrics: NewMetrics(prometheus.NewRegistry()),
			sendCheck: func(context.Context, *AuthMember, string, string) error {
				checks++
				return nil
			},
		},
	}

	if err := s.Rcpt("first@receiver.test", nil); err != nil {
		t.Fatalf("first recipient: %v", err)
	}
	err := s.Rcpt("migrated@example.com", nil)
	if err == nil {
		t.Fatal("example.com recipient accepted, want permanent rejection")
	}
	var smtpErr *serverSMTP.SMTPError
	if !errors.As(err, &smtpErr) {
		t.Fatalf("error type = %T, want *smtp.SMTPError", err)
	}
	if smtpErr.Code != 556 || smtpErr.EnhancedCode != (serverSMTP.EnhancedCode{5, 1, 10}) {
		t.Errorf("SMTP response = %d %v, want 556 5.1.10", smtpErr.Code, smtpErr.EnhancedCode)
	}
	if checks != 1 {
		t.Errorf("advisory send checks = %d, want 1", checks)
	}
	if got := len(s.to); got != 1 {
		t.Errorf("accepted recipients = %d, want 1", got)
	}
}

func TestSMTPAuthBadKey(t *testing.T) {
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

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", "atmos_wrongkey", "127.0.0.1")
	if err := c.Auth(auth); err == nil {
		t.Fatal("expected auth error for wrong key")
	}
}

func TestSMTPAuthenticatedGateRunsOnlyAfterAPIKeyMatch(t *testing.T) {
	apiKey := "atmos_authenticated_gate"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(_ context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID: did, Status: relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	srv, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()
	gateCalls := 0
	srv.SetAccountClassLookup(func(context.Context, string) (string, error) {
		gateCalls++
		return "", &serverSMTP.SMTPError{
			Code: 535, EnhancedCode: serverSMTP.EnhancedCode{5, 7, 1},
			Message: "blocked by authenticated safety gate",
		}
	})

	badClient, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial bad client: %v", err)
	}
	if err := badClient.Auth(gosmtp.PlainAuth("", "did:plc:testuser", "wrong-key", "127.0.0.1")); err == nil {
		t.Fatal("wrong API key unexpectedly authenticated")
	}
	_ = badClient.Close()
	if gateCalls != 0 {
		t.Fatalf("authenticated gate calls after wrong key = %d, want 0", gateCalls)
	}

	goodClient, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial good client: %v", err)
	}
	defer goodClient.Close()
	err = goodClient.Auth(gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1"))
	if err == nil || !strings.HasPrefix(err.Error(), "535 ") || !strings.Contains(err.Error(), "authenticated safety gate") {
		t.Fatalf("valid-key policy denial = %v, want preserved SMTP 535", err)
	}
	if gateCalls != 1 {
		t.Fatalf("authenticated gate calls after valid key = %d, want 1", gateCalls)
	}
}

func TestSMTPAuthSuspended(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    did,
			Status: relaystore.StatusSuspended,
			Domains: []DomainInfo{{
				Domain:     "example.com",
				APIKeyHash: hash,
			}},
		}, nil
	}

	_, addr, cleanup := testSMTPServerWithMemberStatusBase(t, lookup, nil, nil, "https://staging.example.test/")
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	if err := c.Auth(auth); err == nil {
		t.Fatal("expected auth error for suspended account")
	} else {
		if !strings.Contains(err.Error(), "https://staging.example.test/member/status") {
			t.Fatalf("suspended response = %q, want deployment-specific member status URL", err)
		}
		if strings.Contains(err.Error(), "smtp.atmos.email") {
			t.Fatalf("suspended response leaked production status URL: %q", err)
		}
	}
}

func TestMemberStatusEndpointUsesConfiguredDeploymentOrRelativeFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		base string
		want string
	}{
		{name: "configured deployment", base: "https://staging.example.test/relay/", want: "https://staging.example.test/relay/member/status"},
		{name: "empty", base: "", want: "/member/status"},
		{name: "relative input", base: "/wrong-deployment", want: "/member/status"},
		{name: "plaintext origin rejected", base: "http://example.test", want: "/member/status"},
		{name: "userinfo rejected", base: "https://member-key@example.test", want: "/member/status"},
		{name: "non-http scheme rejected", base: "ftp://example.test", want: "/member/status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := MemberStatusEndpoint(tc.base); got != tc.want {
				t.Fatalf("MemberStatusEndpoint(%q) = %q, want %q", tc.base, got, tc.want)
			}
		})
	}
}

func TestSMTPDomainValidation(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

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

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("auth: %v", err)
	}

	// Correct domain should work
	if err := c.Mail("noreply@example.com"); err != nil {
		t.Fatalf("MAIL FROM with correct domain: %v", err)
	}

	c.Reset()

	// Wrong domain should fail
	if err := c.Mail("noreply@evil.com"); err == nil {
		t.Fatal("expected error for wrong sender domain")
	}
}

func TestSMTPCarriesDomainLimitOverridesForScopedAndAccountKeys(t *testing.T) {
	for _, allDomains := range []bool{false, true} {
		name := "domain-scoped key"
		if allDomains {
			name = "account-scoped key"
		}
		t.Run(name, func(t *testing.T) {
			apiKey := "atmos_domain_limit_projection"
			hash, _ := HashAPIKey(apiKey)
			lookup := func(context.Context, string) (*MemberWithDomains, error) {
				m := &MemberWithDomains{
					DID: "did:plc:domainlimitprojection", Status: relaystore.StatusActive,
					HourlyLimit: 500, DailyLimit: 2500,
					Domains: []DomainInfo{{
						Domain: "limited.example", APIKeyHash: hash,
						HourlyLimitOverride: 120, DailyLimitOverride: 800,
					}},
				}
				if allDomains {
					m.APIKeys = []APIKeyAuth{{ID: "key_all", Hash: hash, ScopeDomain: ""}}
					m.Domains[0].APIKeyHash = nil
				}
				return m, nil
			}
			seen := make(chan [2]int, 1)
			check := func(_ context.Context, member *AuthMember, _, _ string) error {
				seen <- [2]int{member.DomainHourlyLimitOverride, member.DomainDailyLimitOverride}
				return nil
			}
			_, addr, cleanup := testSMTPServer(t, lookup, check, nil)
			defer cleanup()

			c, err := gosmtp.Dial(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Auth(gosmtp.PlainAuth("", "did:plc:domainlimitprojection", apiKey, "127.0.0.1")); err != nil {
				t.Fatalf("AUTH: %v", err)
			}
			if err := c.Mail("sender@limited.example"); err != nil {
				t.Fatalf("MAIL FROM: %v", err)
			}
			if err := c.Rcpt("recipient@example.test"); err != nil {
				t.Fatalf("RCPT TO: %v", err)
			}
			if got := <-seen; got != [2]int{120, 800} {
				t.Fatalf("domain limit overrides = %v, want [120 800]", got)
			}
		})
	}
}

func TestSMTPFullFlow(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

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

	var mu sync.Mutex
	var accepted []struct {
		from string
		to   []string
		data []byte
	}

	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		mu.Lock()
		accepted = append(accepted, struct {
			from string
			to   []string
			data []byte
		}{from, to, data})
		mu.Unlock()
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("auth: %v", err)
	}

	if err := c.Mail("noreply@example.com"); err != nil {
		t.Fatalf("MAIL FROM: %v", err)
	}
	if err := c.Rcpt("user@gmail.com"); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}

	w, err := c.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	msg := "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nHello\r\n"
	fmt.Fprint(w, msg)
	if err := w.Close(); err != nil {
		t.Fatalf("close data: %v", err)
	}

	c.Quit()

	mu.Lock()
	defer mu.Unlock()
	if len(accepted) != 1 {
		t.Fatalf("accepted %d messages, want 1", len(accepted))
	}
	if accepted[0].from != "noreply@example.com" {
		t.Errorf("from = %q, want %q", accepted[0].from, "noreply@example.com")
	}
	if len(accepted[0].to) != 1 || accepted[0].to[0] != "user@gmail.com" {
		t.Errorf("to = %v, want [user@gmail.com]", accepted[0].to)
	}
}

func TestSMTPRefreshesAccountClassForEachMessage(t *testing.T) {
	apiKey := "atmos_account_class_refresh"
	hash, _ := HashAPIKey(apiKey)
	var mu sync.Mutex
	accountClass := relaystore.AccountClassEnterprise
	fullLookupCalls := 0
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		mu.Lock()
		fullLookupCalls++
		class := accountClass
		mu.Unlock()
		return &MemberWithDomains{
			DID: did, Status: relaystore.StatusActive, AccountClass: class,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	seen := make(chan string, 1)
	check := func(_ context.Context, member *AuthMember, _, _ string) error {
		seen <- member.AccountClass
		return nil
	}
	srv, addr, cleanup := testSMTPServer(t, lookup, check, nil)
	srv.SetAccountClassLookup(func(context.Context, string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return accountClass, nil
	})
	defer cleanup()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")); err != nil {
		t.Fatalf("auth: %v", err)
	}
	mu.Lock()
	accountClass = relaystore.AccountClassStandard
	mu.Unlock()
	if err := c.Mail("noreply@example.com"); err != nil {
		t.Fatalf("MAIL FROM after downgrade: %v", err)
	}
	if err := c.Rcpt("user@gmail.com"); err != nil {
		t.Fatalf("RCPT TO after downgrade: %v", err)
	}
	if got := <-seen; got != relaystore.AccountClassStandard {
		t.Fatalf("send check AccountClass = %q, want refreshed standard", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if fullLookupCalls != 1 {
		t.Fatalf("full authentication lookup called %d times, want AUTH only", fullLookupCalls)
	}
}

func TestSMTPAuthenticatedAccountRefreshPreservesPermanentLookupDenial(t *testing.T) {
	apiKey := "atmos_account_class_refresh_denial"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	srv, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	srv.SetAccountClassLookup(func(context.Context, string) (string, error) {
		return "", &serverSMTP.SMTPError{
			Code:         535,
			EnhancedCode: serverSMTP.EnhancedCode{5, 7, 8},
			Message:      "account pending deletion",
		}
	})
	defer cleanup()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1"))
	if err == nil {
		t.Fatal("AUTH after permanent lookup denial succeeded, want 535")
	}
	if got := err.Error(); !strings.HasPrefix(got, "535 ") || !strings.Contains(got, "account pending deletion") {
		t.Fatalf("AUTH error = %q, want preserved 535 account pending deletion", got)
	}
}

func TestSMTPAccountClassRefreshDefaultsLegacyEmptyClassToStandard(t *testing.T) {
	apiKey := "atmos_account_class_legacy_empty"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(context.Context, string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID: "did:plc:testuser", Status: relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	seen := make(chan string, 1)
	check := func(_ context.Context, member *AuthMember, _, _ string) error {
		seen <- member.AccountClass
		return nil
	}
	_, addr, cleanup := testSMTPServer(t, lookup, check, nil)
	defer cleanup()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")); err != nil {
		t.Fatalf("auth: %v", err)
	}
	if err := c.Mail("noreply@example.com"); err != nil {
		t.Fatalf("MAIL FROM with legacy empty account class: %v", err)
	}
	if err := c.Rcpt("user@gmail.com"); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}
	if got := <-seen; got != relaystore.AccountClassStandard {
		t.Fatalf("send check AccountClass = %q, want standard", got)
	}
}

func TestSMTPSendCheckRejection(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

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

	check := func(ctx context.Context, member *AuthMember, from, to string) error {
		return fmt.Errorf("rate limited")
	}

	_, addr, cleanup := testSMTPServer(t, lookup, check, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	c.Auth(auth)
	c.Mail("noreply@example.com")

	if err := c.Rcpt("user@gmail.com"); err == nil {
		t.Fatal("expected RCPT TO rejection from send check")
	}
}

func TestSMTPAcceptErrorPassthrough(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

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

	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		return fmt.Errorf("delivery queue full — try again later")
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	c.Auth(auth)
	c.Mail("noreply@example.com")
	c.Rcpt("user@gmail.com")

	w, err := c.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	msg := "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nHello\r\n"
	fmt.Fprint(w, msg)
	err = w.Close()
	if err == nil {
		t.Fatal("expected error from onAccept rejection")
	}

	// The specific error message should be passed through, not a generic message
	errStr := err.Error()
	if !strings.Contains(errStr, "delivery queue full") {
		t.Errorf("error should contain specific message, got: %q", errStr)
	}
}

func TestSMTPAcceptPreservesPermanentSMTPError(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

	lookup := func(context.Context, string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    "did:plc:testuser",
			Status: relaystore.StatusActive,
			Domains: []DomainInfo{{
				Domain:     "example.com",
				APIKeyHash: hash,
			}},
		}, nil
	}
	accept := func(context.Context, *AuthMember, string, []string, []byte) error {
		return &serverSMTP.SMTPError{
			Code:         550,
			EnhancedCode: serverSMTP.EnhancedCode{5, 7, 1},
			Message:      "account suspended by safety system",
		}
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if err := c.Auth(gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")); err != nil {
		t.Fatalf("auth: %v", err)
	}
	if err := c.Mail("noreply@example.com"); err != nil {
		t.Fatalf("MAIL FROM: %v", err)
	}
	if err := c.Rcpt("user@gmail.com"); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	if _, err := fmt.Fprint(w, "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nHello\r\n"); err != nil {
		t.Fatalf("write DATA: %v", err)
	}
	err = w.Close()
	if err == nil {
		t.Fatal("DATA close succeeded, want permanent Osprey rejection")
	}
	var smtpReply *textproto.Error
	if !errors.As(err, &smtpReply) || smtpReply.Code != 550 {
		t.Fatalf("DATA close error = %T %q, want outer SMTP reply code 550", err, err)
	}
	if !strings.Contains(smtpReply.Msg, "5.7.1 account suspended by safety system") {
		t.Fatalf("DATA close message = %q, want 5.7.1 safety rejection", smtpReply.Msg)
	}
}

func TestSMTPAuthMultiDomain(t *testing.T) {
	// Two domains under one DID — the API key determines which domain is selected
	key1 := "atmos_domainkey1"
	key2 := "atmos_domainkey2"
	hash1, _ := HashAPIKey(key1)
	hash2, _ := HashAPIKey(key2)

	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		if did == "did:plc:multidomain" {
			return &MemberWithDomains{
				DID:    "did:plc:multidomain",
				Status: relaystore.StatusActive,
				Domains: []DomainInfo{
					{Domain: "alpha.com", APIKeyHash: hash1},
					{Domain: "beta.com", APIKeyHash: hash2},
				},
			}, nil
		}
		return nil, nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	// Auth with key2 should work and select beta.com
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:multidomain", key2, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("auth with key2: %v", err)
	}

	// Sending from beta.com should work
	if err := c.Mail("noreply@beta.com"); err != nil {
		t.Fatalf("MAIL FROM beta.com: %v", err)
	}
	c.Reset()

	// Sending from alpha.com should fail (key2 matched beta.com)
	if err := c.Mail("noreply@alpha.com"); err == nil {
		t.Fatal("expected error for wrong sender domain (alpha.com with key2)")
	}
}

func TestSMTPAuthWrongKeyMultiDomain(t *testing.T) {
	hash1, _ := HashAPIKey("atmos_realkey1")
	hash2, _ := HashAPIKey("atmos_realkey2")

	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:    did,
			Status: relaystore.StatusActive,
			Domains: []DomainInfo{
				{Domain: "alpha.com", APIKeyHash: hash1},
				{Domain: "beta.com", APIKeyHash: hash2},
			},
		}, nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	// A key that doesn't match any domain should fail
	auth := gosmtp.PlainAuth("", "did:plc:test", "atmos_nonesuch", "127.0.0.1")
	if err := c.Auth(auth); err == nil {
		t.Fatal("expected auth error for key matching no domain")
	}
}

// --- From Header Validation ---

func TestValidateFromHeaderValid(t *testing.T) {
	msg := "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("valid From header rejected: %v", err)
	}
}

func TestValidateFromHeaderWithDisplayName(t *testing.T) {
	msg := "From: Test Sender <noreply@example.com>\r\nTo: user@example.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("valid From with display name rejected: %v", err)
	}
}

func TestValidateFromHeaderAngleBracketsOnly(t *testing.T) {
	msg := "From: <noreply@example.com>\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("valid From with angle brackets rejected: %v", err)
	}
}

func TestValidateFromHeaderCaseInsensitive(t *testing.T) {
	msg := "From: noreply@Example.COM\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("case-insensitive domain rejected: %v", err)
	}
}

func TestValidateFromHeaderDomainMismatch(t *testing.T) {
	msg := "From: ceo@bigbank.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("forged From header should be rejected")
	}
	if !strings.Contains(err.Error(), "bigbank.com") {
		t.Errorf("error should mention forged domain: %v", err)
	}
}

func TestValidateFromHeaderMissing(t *testing.T) {
	msg := "To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("missing From header should be rejected")
	}
}

func TestValidateFromHeaderSubdomainMismatch(t *testing.T) {
	// mail.example.com is NOT example.com — subdomains must match exactly
	msg := "From: noreply@mail.example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("subdomain mismatch should be rejected")
	}
}

func TestValidateFromHeaderMultiAddressRejected(t *testing.T) {
	// Attack: craft a From header with two addresses where the second passes validation
	// but the first (displayed by many clients) is the attacker's address.
	msg := "From: attacker@evil.com, \"Friendly\" <legit@example.com>\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("multi-address From header should be rejected")
	}
}

// --- Sender / Resent-* header validation (#225) ---
//
// Gmail and other large receivers fall back to Sender for DMARC alignment
// when From contains multiple authors. A member that passes the From check
// can still spoof a third party via a forged Sender — so we extend the
// alignment check to every author/agent header RFC 5322 defines.

func TestValidateFromHeader_SenderAligned(t *testing.T) {
	msg := "From: noreply@example.com\r\nSender: ops@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("aligned Sender rejected: %v", err)
	}
}

func TestValidateFromHeader_SenderSpoofed(t *testing.T) {
	// Author looks legit but Sender impersonates a bank — Gmail uses Sender
	// for DMARC alignment when present, so this must be blocked.
	msg := "From: noreply@example.com\r\nSender: ceo@bigbank.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("spoofed Sender header should be rejected")
	}
	if !strings.Contains(err.Error(), "Sender") {
		t.Errorf("error should mention Sender header: %v", err)
	}
	if !strings.Contains(err.Error(), "bigbank.com") {
		t.Errorf("error should name the spoofed domain: %v", err)
	}
}

func TestValidateFromHeader_SenderEmptyOk(t *testing.T) {
	// Empty/absent Sender is fine — it's only meaningful when present.
	msg := "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("absent Sender should not be required: %v", err)
	}
}

func TestValidateFromHeader_ResentFromSpoofed(t *testing.T) {
	msg := "From: noreply@example.com\r\nResent-From: ceo@bigbank.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("spoofed Resent-From header should be rejected")
	}
	if !strings.Contains(err.Error(), "Resent-From") {
		t.Errorf("error should mention Resent-From: %v", err)
	}
}

func TestValidateFromHeader_ResentSenderSpoofed(t *testing.T) {
	msg := "From: noreply@example.com\r\nResent-Sender: ceo@bigbank.com\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("spoofed Resent-Sender header should be rejected")
	}
}

func TestValidateFromHeader_ResentFromMultipleHopsAllAligned(t *testing.T) {
	// RFC 5322 §3.6.6: each forward hop prepends its own Resent-* block.
	// When the relay is the (only) re-mailer, all hops are us, and all
	// should be aligned with the member's domain.
	msg := "From: noreply@example.com\r\n" +
		"Resent-From: ops@example.com\r\n" +
		"Resent-From: ops2@example.com\r\n" +
		"To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	if err := validateFromHeader([]byte(msg), "example.com"); err != nil {
		t.Fatalf("multiple aligned Resent-From hops rejected: %v", err)
	}
}

func TestValidateFromHeader_ResentFromMultipleHopsOneSpoofed(t *testing.T) {
	// One hop is forged → reject. Otherwise an attacker could chain a
	// legitimate hop after a spoofed one to slip past a "first-only" check.
	msg := "From: noreply@example.com\r\n" +
		"Resent-From: ops@example.com\r\n" +
		"Resent-From: ceo@bigbank.com\r\n" +
		"To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("forged hop in Resent-From chain should be rejected")
	}
	if !strings.Contains(err.Error(), "bigbank.com") {
		t.Errorf("error should identify spoofed hop: %v", err)
	}
}

func TestValidateFromHeader_SenderMultiAddressRejected(t *testing.T) {
	// Same multi-address attack as From, but on Sender.
	msg := "From: noreply@example.com\r\nSender: attacker@evil.com, \"Friendly\" <legit@example.com>\r\nTo: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("multi-address Sender header should be rejected")
	}
}

// --- Duplicate single-occurrence header attack (#1055 / gitea #1340 M4) ---
//
// header.Get("From") returns only the FIRST From line. A member can submit
// TWO From: lines — the first aligned (so the per-address check on Get() passes)
// and the second forged. The relay would then DKIM-sign a message that many
// MUAs render using the second (forged) From, phishing under our signature.
// RFC 5322 §3.6 mandates exactly one From and at most one Sender; we reject
// any message that violates that BEFORE the per-address alignment check.

func TestValidateFromHeader_DuplicateFromSecondSpoofed(t *testing.T) {
	// First From aligns with the member domain (passes Get()-based check);
	// the second is forged. Must be rejected because Values("From") != 1.
	msg := "From: noreply@example.com\r\n" +
		"From: ceo@bigbank.com\r\n" +
		"To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("duplicate From header (second spoofed) should be rejected")
	}
	if !strings.Contains(err.Error(), "From") {
		t.Errorf("error should mention From header: %v", err)
	}
}

func TestValidateFromHeader_DuplicateFromBothAligned(t *testing.T) {
	// Even two aligned From lines violate RFC 5322 §3.6 (From is single-occurrence)
	// and are ambiguous to receivers — reject rather than guess.
	msg := "From: noreply@example.com\r\n" +
		"From: ops@example.com\r\n" +
		"To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("duplicate From header (both aligned) should still be rejected")
	}
}

func TestValidateFromHeader_DuplicateSenderSecondSpoofed(t *testing.T) {
	// Sender is at-most-once per RFC 5322. Two Sender lines, second forged:
	// Get() would only see the aligned first one. Reject on Values("Sender") > 1.
	msg := "From: noreply@example.com\r\n" +
		"Sender: ops@example.com\r\n" +
		"Sender: ceo@bigbank.com\r\n" +
		"To: user@gmail.com\r\nSubject: Test\r\n\r\nBody\r\n"
	err := validateFromHeader([]byte(msg), "example.com")
	if err == nil {
		t.Fatal("duplicate Sender header (second spoofed) should be rejected")
	}
	if !strings.Contains(err.Error(), "Sender") {
		t.Errorf("error should mention Sender header: %v", err)
	}
}

func TestSMTPFromHeaderPhishingBlocked(t *testing.T) {
	// End-to-end test: member for example.com tries to send with From: ceo@bigbank.com
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)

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

	var accepted int
	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		accepted++
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	auth := gosmtp.PlainAuth("", "did:plc:testuser", apiKey, "127.0.0.1")
	c.Auth(auth)
	c.Mail("noreply@example.com") // envelope sender is valid
	c.Rcpt("victim@gmail.com")

	w, err := c.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	// Forged From header — different domain than registered
	msg := "From: ceo@bigbank.com\r\nTo: victim@gmail.com\r\nSubject: Wire Transfer\r\n\r\nPlease send money\r\n"
	fmt.Fprint(w, msg)
	if err := w.Close(); err == nil {
		t.Fatal("expected rejection for forged From header, but message was accepted")
	}

	if accepted != 0 {
		t.Errorf("onAccept was called %d times, should be 0 (blocked before accept)", accepted)
	}
}

// --- Queue Tests ---

func TestVERPReturnPath(t *testing.T) {
	verp := VERPReturnPath("did:plc:test123", "user@gmail.com", "atmos.email")

	if !strings.HasPrefix(verp, "bounces+") {
		t.Errorf("VERP should start with bounces+, got %q", verp)
	}
	if !strings.HasSuffix(verp, "@atmos.email") {
		t.Errorf("VERP should end with @atmos.email, got %q", verp)
	}

	// Same inputs should produce same VERP
	verp2 := VERPReturnPath("did:plc:test123", "user@gmail.com", "atmos.email")
	if verp != verp2 {
		t.Errorf("VERP not deterministic: %q != %q", verp, verp2)
	}

	// Different inputs should produce different VERP
	verp3 := VERPReturnPath("did:plc:other", "user@gmail.com", "atmos.email")
	if verp == verp3 {
		t.Error("different DIDs should produce different VERP")
	}
}

func TestQueueDepth(t *testing.T) {
	q := NewQueue(nil, QueueConfig{})

	if q.Depth() != 0 {
		t.Errorf("empty queue depth = %d, want 0", q.Depth())
	}

	if err := q.Enqueue(&QueueEntry{ID: 1, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("test")}); err != nil {
		t.Fatal(err)
	}
	if q.Depth() != 1 {
		t.Errorf("queue depth = %d, want 1", q.Depth())
	}

	if err := q.Enqueue(&QueueEntry{ID: 2, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("test")}); err != nil {
		t.Fatal(err)
	}
	if q.Depth() != 2 {
		t.Errorf("queue depth = %d, want 2", q.Depth())
	}
}

// --- Protocol-level CRLF / smuggling regression pins (#171) ---

// rawSMTP is a minimal raw-socket SMTP client used for tests that need to
// send malformed command lines net/smtp would refuse to produce. Returns
// the underlying conn and a helper to issue a line + read the first
// response line (textproto-style: status + text, no continuation parsing).
type rawSMTP struct {
	conn net.Conn
	buf  [4096]byte
}

// Race instrumentation plus concurrent package jobs can pause the in-process
// SMTP server for several seconds on shared CI hosts. Keep protocol assertions
// bounded while allowing scheduler contention to clear; production SMTP
// timeouts are configured independently.
const rawSMTPTestTimeout = 15 * time.Second

func newRawSMTP(t *testing.T, addr string) *rawSMTP {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, rawSMTPTestTimeout)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	r := &rawSMTP{conn: conn}
	// Drain greeting
	r.readResp(t)
	return r
}

func (r *rawSMTP) send(t *testing.T, line string) string {
	t.Helper()
	r.conn.SetWriteDeadline(time.Now().Add(rawSMTPTestTimeout))
	if _, err := r.conn.Write([]byte(line)); err != nil {
		t.Fatalf("write %q: %v", line, err)
	}
	return r.readResp(t)
}

// readResp reads until we see a full SMTP final-line response (NNN<space>...CRLF).
// Continuation lines use NNN-<text>. We accumulate until the final-line pattern
// is observed or the read deadline hits.
func (r *rawSMTP) readResp(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(rawSMTPTestTimeout)
	var acc strings.Builder
	for {
		r.conn.SetReadDeadline(deadline)
		n, err := r.conn.Read(r.buf[:])
		if n > 0 {
			acc.Write(r.buf[:n])
		}
		if err != nil {
			return acc.String()
		}
		if isFinalSMTPResp(acc.String()) {
			return acc.String()
		}
	}
}

// isFinalSMTPResp reports whether the accumulated response contains at least
// one "NNN<space>..." final-line (as opposed to only "NNN-<text>" continuations).
func isFinalSMTPResp(s string) bool {
	for _, line := range strings.Split(s, "\r\n") {
		if len(line) >= 4 && line[0] >= '2' && line[0] <= '5' &&
			line[1] >= '0' && line[1] <= '9' &&
			line[2] >= '0' && line[2] <= '9' &&
			line[3] == ' ' {
			return true
		}
	}
	return false
}

func (r *rawSMTP) close() { r.conn.Close() }

// TestMailFrom_RejectsCRLF pins that an attacker cannot embed CRLF in the
// MAIL FROM address value to smuggle characters into the session state.
// go-smtp's textproto.ReadLine terminates commands at the first CRLF, so
// the sequence "MAIL FROM:<a@example.com>\r\nRCPT TO:<evil>\r\n" is
// parsed as two independent commands. The critical guarantee: the sender
// address stored in session state is exactly "a@example.com" — it does
// NOT contain CRLF, so nothing downstream (VERP construction, logs,
// outbound MAIL FROM on delivery) can emit CRLF.
func TestMailFrom_RejectsCRLF(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:     did,
			Status:  relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	var captured struct {
		mu   sync.Mutex
		from string
		to   []string
	}
	var accepted sync.WaitGroup
	accepted.Add(1)
	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		captured.mu.Lock()
		captured.from = from
		captured.to = append([]string(nil), to...)
		captured.mu.Unlock()
		accepted.Done()
		return nil
	}
	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()
	r.send(t, "EHLO client.test\r\n")
	authPayload := "\x00did:plc:testuser\x00" + apiKey
	if resp := r.send(t, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte(authPayload))+"\r\n"); !strings.Contains(resp, "235") {
		t.Fatalf("AUTH: %s", resp)
	}

	// Attempt injection. Everything after \r\n is a separate command.
	r.send(t, "MAIL FROM:<noreply@example.com>\r\nRCPT TO:<victim@evil.com>\r\n")
	r.readResp(t) // drain response from smuggled RCPT TO (realign pipeline)
	// Continue a clean session so we can verify state.
	r.send(t, "RCPT TO:<user@gmail.com>\r\n")
	r.send(t, "DATA\r\n")
	r.send(t, "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: x\r\n\r\nbody\r\n.\r\n")

	accepted.Wait()
	captured.mu.Lock()
	defer captured.mu.Unlock()
	// Injection guard: the MAIL FROM value must be exactly what was in
	// the first line — no CRLF, no bleed-through from the smuggled RCPT.
	if captured.from != "noreply@example.com" {
		t.Errorf("envelope sender leaked or was mangled: got %q", captured.from)
	}
	if strings.ContainsAny(captured.from, "\r\n") {
		t.Errorf("envelope sender contains CRLF: %q", captured.from)
	}
	// The smuggled RCPT on line 2 is — correctly — processed as a
	// separate command by go-smtp's line-oriented parser. It lands in
	// the recipient list as its own string, NOT concatenated with line 1.
	// What we're pinning: every recipient string is CRLF-free.
	for _, to := range captured.to {
		if strings.ContainsAny(to, "\r\n") {
			t.Errorf("recipient contains CRLF: %q", to)
		}
	}
}

// TestRcptTo_RejectsCRLF pins the same CRLF-in-argument guarantee for
// RCPT TO. Session state must never contain a recipient value with
// embedded CRLF.
func TestRcptTo_RejectsCRLF(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:     did,
			Status:  relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	var captured struct {
		mu sync.Mutex
		to []string
	}
	var accepted sync.WaitGroup
	accepted.Add(1)
	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		captured.mu.Lock()
		captured.to = append([]string(nil), to...)
		captured.mu.Unlock()
		accepted.Done()
		return nil
	}
	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()
	r.send(t, "EHLO client.test\r\n")
	authPayload := "\x00did:plc:testuser\x00" + apiKey
	if resp := r.send(t, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte(authPayload))+"\r\n"); !strings.Contains(resp, "235") {
		t.Fatalf("AUTH: %s", resp)
	}

	r.send(t, "MAIL FROM:<noreply@example.com>\r\n")
	// CRLF injection into RCPT TO.
	r.send(t, "RCPT TO:<user@gmail.com>\r\nRCPT TO:<smuggled@evil.com>\r\n")
	r.readResp(t) // drain response from smuggled RCPT TO (realign pipeline)
	r.send(t, "DATA\r\n")
	r.send(t, "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: x\r\n\r\nbody\r\n.\r\n")

	accepted.Wait()
	captured.mu.Lock()
	defer captured.mu.Unlock()
	for _, to := range captured.to {
		if strings.ContainsAny(to, "\r\n") {
			t.Errorf("recipient contains CRLF: %q", to)
		}
	}
	// The smuggled RCPT IS processed (as a separate legitimate command) and
	// will appear in the list — that's fine; CRLF wasn't embedded in any
	// value. The guard we care about is that NO single recipient string
	// contains \r or \n.
}

// TestDataBody_EndOfDataSmugglingAcceptance is the end-to-end version of
// TestDataBody_EndOfDataSmugglingAttempt: a complete authenticated session
// submits a body containing bare-LF end-of-data look-alikes via a RAW
// socket (bypassing net/smtp's client-side normalization) and verifies
// the server rejects with 554.
//
// Using net/smtp's gosmtp.Client here would NOT test the server guard —
// textproto.DotWriter normalizes bare \n to \r\n client-side, so the
// malicious bytes never hit the wire. Real attackers send raw bytes;
// the server's guard is the only line of defense.
func TestDataBody_EndOfDataSmugglingAcceptance(t *testing.T) {
	apiKey := "atmos_testkey123"
	hash, _ := HashAPIKey(apiKey)
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID:     did,
			Status:  relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "example.com", APIKeyHash: hash}},
		}, nil
	}
	var accepted int
	var mu sync.Mutex
	accept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		mu.Lock()
		accepted++
		mu.Unlock()
		return nil
	}
	_, addr, cleanup := testSMTPServer(t, lookup, nil, accept)
	defer cleanup()

	r := newRawSMTP(t, addr)
	defer r.close()

	if resp := r.send(t, "EHLO client.test\r\n"); !strings.Contains(resp, "250") {
		t.Fatalf("EHLO: %s", resp)
	}
	authPayload := "\x00did:plc:testuser\x00" + apiKey
	if resp := r.send(t, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte(authPayload))+"\r\n"); !strings.Contains(resp, "235") {
		t.Fatalf("AUTH: %s", resp)
	}
	if resp := r.send(t, "MAIL FROM:<noreply@example.com>\r\n"); !strings.Contains(resp, "250") {
		t.Fatalf("MAIL FROM: %s", resp)
	}
	if resp := r.send(t, "RCPT TO:<user@gmail.com>\r\n"); !strings.Contains(resp, "250") {
		t.Fatalf("RCPT TO: %s", resp)
	}
	if resp := r.send(t, "DATA\r\n"); !strings.Contains(resp, "354") {
		t.Fatalf("DATA: %s", resp)
	}

	// Raw body: headers + "\n.\r\n" in body — a bare-LF line terminator
	// that a permissive downstream MTA could misinterpret as end-of-data,
	// smuggling the subsequent "MAIL FROM:..." as a new SMTP command.
	// End with the canonical CRLF.CRLF so our server terminates DATA.
	body := "From: noreply@example.com\r\nTo: user@gmail.com\r\nSubject: Hi\r\n\r\n" +
		"Body line one\n.\r\nMAIL FROM:<attacker@evil.com>\r\n.\r\n"
	resp := r.send(t, body)

	// Must be rejected with 554 (or any 5xx).
	if !strings.Contains(resp, "554") && !strings.Contains(resp, "5.6.0") {
		t.Errorf("expected 554 rejection for smuggling body, got: %q", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if accepted != 0 {
		t.Errorf("onAccept called %d times — smuggling body must never reach delivery", accepted)
	}
}

// TestSRS_ForwardingLoopBounded pins that the Forwarder does not re-wrap an
// already-SRS-rewritten envelope sender. Without this check, a misrouted
// inbound message whose Return-Path is SRS0=...@atmos.email would be
// re-encoded into SRS0=...=SRS0%3D... — an infinite chain bounded only by
// the SMTP address length limit.
func TestSRS_ForwardingLoopBounded(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	// Construct an already-SRS-rewritten address using the same rewriter
	// the forwarder uses. In practice this would have been produced by a
	// prior hop through this same relay (or another SRS forwarder with our
	// domain — shouldn't happen, but the defense is worth having).
	srs := f.srs
	wrapped, err := srs.Rewrite("person@gmail.com")
	if err != nil {
		t.Fatalf("srs rewrite: %v", err)
	}
	if !srs.IsSRS(wrapped) {
		t.Fatalf("expected IsSRS=true for %q", wrapped)
	}

	// Forward with the already-wrapped address. The forwarder MUST detect
	// it's already SRS and NOT re-wrap.
	if err := f.Forward(context.Background(), wrapped, "member@example.com", []byte("msg")); err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if cap.lastEntry == nil {
		t.Fatal("deliver not called")
	}

	// The envelope sender passed to delivery must equal the input (not a
	// re-wrapped chain). If the guard is missing, we'd see SRS0=X=SRS0%3D...
	// here — far longer than the single-level address.
	if cap.lastEntry.From != wrapped {
		t.Errorf("SRS loop: envelope sender was re-rewrapped\nbefore: %q\nafter:  %q",
			wrapped, cap.lastEntry.From)
	}
	// And no double-wrapping: the SRS portion should appear exactly once.
	if n := strings.Count(cap.lastEntry.From, "SRS0="); n != 1 {
		t.Errorf("SRS0= should appear exactly once in non-rewrapped forward, got %d in %q",
			n, cap.lastEntry.From)
	}
}

// TestForwarder_RefusesCRLFInAddresses pins that even if an address with
// CRLF somehow reaches the forwarder (bug upstream, misrouted path), we
// refuse to deliver rather than emit CRLF into MAIL FROM / RCPT TO on
// the wire.
func TestForwarder_RefusesCRLFInAddresses(t *testing.T) {
	f, cap := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})

	// Put CRLF in the recipient. SRS isn't invoked for "to", so this
	// reaches the guard cleanly.
	err := f.Forward(context.Background(), "person@gmail.com",
		"member@example.com\r\nRCPT TO:<attacker@evil.com>", []byte("msg"))
	if err == nil {
		t.Fatal("expected rejection for CRLF in recipient")
	}
	if cap.lastEntry != nil {
		t.Error("deliver must not be called when recipient contains CRLF")
	}
}

// generateTestCert creates a self-signed TLS certificate for testing.
func generateTestCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"Test"}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}

func TestSMTPAdvisoryCheckFollowsAcceptedRecipients(t *testing.T) {
	checks := 0
	recipientChecks := 0
	s := &smtpSession{
		member:     &AuthMember{DID: "did:plc:advisory", Domain: "member.test"},
		sessionCtx: t.Context(),
		server: &SMTPServer{
			accountClassLookup: func(context.Context, string) (string, error) {
				return relaystore.AccountClassStandard, nil
			},
			recipientCheck: func(context.Context, *AuthMember, string) error {
				recipientChecks++
				if recipientChecks == 1 {
					return errors.New("recipient temporarily held")
				}
				return nil
			},
			sendCheck: func(context.Context, *AuthMember, string, string) error {
				checks++
				if checks == 1 {
					return errors.New("policy temporarily unavailable")
				}
				return nil
			},
		},
	}
	if err := s.Mail("sender@member.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Rcpt("held@receiver.test", nil); err == nil || checks != 0 {
		t.Fatal("recipient rejection must leave the advisory check pending")
	}
	if err := s.Rcpt("first@receiver.test", nil); err == nil || checks != 1 {
		t.Fatal("failed advisory check must reject the first recipient")
	}
	if err := s.Rcpt("first@receiver.test", nil); err != nil {
		t.Fatalf("retry first recipient: %v", err)
	}
	if err := s.Rcpt("second@receiver.test", nil); err != nil {
		t.Fatalf("second recipient: %v", err)
	}
	if checks != 2 || len(s.to) != 2 {
		t.Fatalf("checks = %d, recipients = %d, want 2 each", checks, len(s.to))
	}
	for _, reset := range []bool{false, true} {
		if reset {
			s.Reset()
		}
		if err := s.Mail("another@member.test", nil); err != nil {
			t.Fatal(err)
		}
		before := checks
		if err := s.Rcpt("next@receiver.test", nil); err != nil {
			t.Fatal(err)
		}
		if checks != before+1 || len(s.to) != 1 {
			t.Fatalf("new MAIL transaction made %d checks and kept %d recipients", checks-before, len(s.to))
		}
	}
}
