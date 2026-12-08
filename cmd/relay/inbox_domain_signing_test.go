// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInboxDomainSigningAuthorizationMetrics(t *testing.T) {
	for _, purpose := range []string{"provision", "send"} {
		for _, tc := range []struct {
			name, decision, outcome string
			failure                 bool
		}{
			{"allowed", "allow", "success", false},
			{"refused", "refuse", "refused", false},
			{"invalid decision", "private.example.test", "error", false},
			{"unavailable", "", "error", true},
			{"disabled", "", "error", false},
		} {
			t.Run(purpose+"/"+tc.name, func(t *testing.T) {
				reg := prometheus.NewRegistry()
				h := &submissionHandler{metrics: relay.NewMetrics(reg)}
				if tc.name != "disabled" {
					h.inboxDomainSigning = startInboxSigningAuthority(t, func(_ context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
						if in.Purpose != purpose {
							t.Errorf("purpose = %q, want %q", in.Purpose, purpose)
						}
						if tc.failure {
							return inboxDomainSigningResponse{}, errors.New("unavailable")
						}
						return inboxDomainSigningResponse{Decision: tc.decision}, nil
					})
				}
				err := h.authorizeInboxDomainSigning(t.Context(), aliasTestActor, "private.example.test", "private-claim", purpose)
				if (err == nil) != (tc.outcome == "success") || (errors.Is(err, admin.ErrInboxDomainNotAuthorized)) != (tc.outcome == "refused") {
					t.Fatalf("authorization = %v, want %s", err, tc.outcome)
				}
				var expected strings.Builder
				expected.WriteString("# HELP atmosphere_relay_inbox_domain_signing_total Inbox domain signing operations, by operation and outcome.\n# TYPE atmosphere_relay_inbox_domain_signing_total counter\n")
				for _, operation := range []string{"authorize_provision", "authorize_send", "provision"} {
					for _, outcome := range []string{"success", "refused", "error"} {
						value := 0
						if operation == "authorize_"+purpose && outcome == tc.outcome {
							value = 1
						}
						fmt.Fprintf(&expected, "atmosphere_relay_inbox_domain_signing_total{operation=%q,outcome=%q} %d\n", operation, outcome, value)
					}
				}
				if err := testutil.GatherAndCompare(reg, strings.NewReader(expected.String()), "atmosphere_relay_inbox_domain_signing_total"); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func provisionInboxSigningTestDomain(t *testing.T, rig *sendAPITestRig, did, domain, claim, selector string) {
	t.Helper()
	_, err := rig.store.ProvisionInboxDomain(t.Context(), did, domain, claim, func() (relaystore.DomainSigningKeys, error) {
		return generateInboxSigningTestKeys(selector)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func generateInboxSigningTestKeys(selector string) (relaystore.DomainSigningKeys, error) {
	keys, err := relay.GenerateDKIMKeys(selector)
	if err != nil {
		return relaystore.DomainSigningKeys{}, err
	}
	rsa, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		return relaystore.DomainSigningKeys{}, err
	}
	ed, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	return relaystore.DomainSigningKeys{Selector: selector, RSA: rsa, Ed: ed}, err
}

func TestPDSInboxOnlyDomainUsesScopedKeys(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, allowInboxDomainSigning)
	const domain = "inbox-only.example.test"
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "claim", "inboxone")
	status, raw := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "member@"+domain)
	if status != "accepted" || !strings.Contains(raw, "d="+domain+";") || !strings.Contains(raw, "s=inboxoner;") {
		t.Fatalf("status=%s SMTP=%s", status, raw)
	}
	messages, err := rig.store.ListSentEmailsForMember(t.Context(), aliasTestActor, relaystore.SentEmailsFilter{}, 10, 0)
	if err != nil || len(messages) != 1 || rig.h.queue.Depth() != 0 {
		t.Fatalf("Inbox delivery metadata or queue: %d %v", len(messages), err)
	}
	if messages[0].FromAddr == "member@"+domain || messages[0].ToAddr == "bob@example.test" || !strings.HasPrefix(messages[0].MessageID, "hmac:v1:") {
		t.Fatal("Inbox send retained readable delivery metadata")
	}

	keys, err := rig.store.GetInboxDomainSigningKeys(t.Context(), aliasTestActor, domain, "claim")
	if err != nil {
		t.Fatal(err)
	}
	signing, err := relay.DKIMKeysFromStored(keys.Selector, keys.RSA, keys.Ed)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]string{
		signing.RSASelectorName() + "._domainkey." + domain:                                  signing.RSADNSRecord(),
		signing.EdSelectorName() + "._domainkey." + domain:                                   signing.EdDNSRecord(),
		rig.h.operatorKeys.RSASelectorName() + "._domainkey." + rig.h.cfg.OperatorDKIMDomain: rig.h.operatorKeys.RSADNSRecord(),
		rig.h.operatorKeys.EdSelectorName() + "._domainkey." + rig.h.cfg.OperatorDKIMDomain:  rig.h.operatorKeys.EdDNSRecord(),
	}
	verified, err := dkim.VerifyWithOptions(strings.NewReader(raw), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		record, ok := records[strings.TrimSuffix(name, ".")]
		if !ok {
			return nil, errors.New("unexpected DKIM query")
		}
		return []string{record}, nil
	}})
	if err != nil || len(verified) != 4 {
		t.Fatalf("DKIM signatures: %d %v", len(verified), err)
	}
	for _, signature := range verified {
		if signature.Err != nil {
			t.Fatalf("DKIM %s: %v", signature.Domain, signature.Err)
		}
	}
}

func startInboxSigningAuthority(t *testing.T, check func(context.Context, inboxDomainSigningRequest) (inboxDomainSigningResponse, error)) *appcontrol.Client {
	t.Helper()
	const token = "synthetic-inbox-domain-signing-token-000000"
	server, err := appcontrol.NewServer("inbox-domain-signing", token, nil)
	if err != nil {
		t.Fatal(err)
	}
	appcontrol.Register(server, "AuthorizeDomainSigning", check)
	dir, err := os.MkdirTemp("/tmp", "ids-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "authority.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: server}
	go httpServer.Serve(listener)
	t.Cleanup(func() { _ = httpServer.Close() })
	wire, err := appcontrol.NewClient(path, "inbox-domain-signing", token, 300*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	return wire
}

func allowInboxDomainSigning(_ context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
	if in.DID != aliasTestActor || in.ClaimID != "claim" || in.Purpose != "send" {
		return inboxDomainSigningResponse{Decision: "refuse"}, nil
	}
	return inboxDomainSigningResponse{Decision: "allow"}, nil
}

func TestInboxDomainSigningRefusesUncertainOrRevokedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name        string
		decision    string
		failAt      int32
		unavailable bool
		want        string
	}{
		{"revoked before signing", "refuse", 1, false, "failed"},
		{"revoked before acceptance", "refuse", 2, false, "failed"},
		{"revoked before release", "refuse", 3, false, "failed"},
		{"authority down at release", "", 3, true, "retry"},
		{"unknown decision", "maybe", 1, false, "retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxAliasRig(t)
			rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
			var calls atomic.Int32
			rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(_ context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
				if in.DID != aliasTestActor || in.Domain != "inbox-only.example.test" || in.ClaimID != "claim" || in.Purpose != "send" {
					return inboxDomainSigningResponse{}, errors.New("wrong signing scope")
				}
				if calls.Add(1) == tc.failAt {
					if tc.unavailable {
						return inboxDomainSigningResponse{}, errors.New("offline")
					}
					return inboxDomainSigningResponse{Decision: tc.decision}, nil
				}
				return inboxDomainSigningResponse{Decision: "allow"}, nil
			})
			provisionInboxSigningTestDomain(t, rig, aliasTestActor, "inbox-only.example.test", "claim", "inboxone")
			status, raw := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "member@inbox-only.example.test")
			if status != tc.want || raw != "" {
				t.Fatalf("status=%s calls=%d SMTP=%s", status, calls.Load(), raw)
			}
		})
	}
}

func TestInboxDomainSigningRetryAndRotation(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	var online atomic.Bool
	var currentClaim atomic.Value
	currentClaim.Store("claim")
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(_ context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
		if !online.Load() {
			return inboxDomainSigningResponse{}, errors.New("offline")
		}
		if in.ClaimID != currentClaim.Load().(string) {
			return inboxDomainSigningResponse{Decision: "refuse"}, nil
		}
		return inboxDomainSigningResponse{Decision: "allow"}, nil
	})
	const domain = "inbox-only.example.test"
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "claim", "inboxone")
	status, raw := sendInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "member@"+domain, 1)
	if status != "retry" || raw != "" {
		t.Fatalf("outage status=%s SMTP=%s", status, raw)
	}
	online.Store(true)
	status, raw = sendInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "member@"+domain, 2)
	if status != "accepted" || !strings.Contains(raw, "s=inboxoner;") {
		t.Fatalf("retry status=%s SMTP=%s", status, raw)
	}
	if err := rig.store.ReleaseInboxDomain(t.Context(), aliasTestActor, domain, "claim"); err != nil {
		t.Fatal(err)
	}
	currentClaim.Store("rotated")
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "rotated", "inboxtwo")
	status, raw = sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "second@"+domain)
	if status != "accepted" || !strings.Contains(raw, "s=inboxtwor;") || strings.Contains(raw, "s=inboxoner;") {
		t.Fatalf("rotation status=%s SMTP=%s", status, raw)
	}
	if err := rig.store.ReleaseInboxDomain(t.Context(), aliasTestActor, domain, "rotated"); err != nil {
		t.Fatal(err)
	}
	status, raw = sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "revoked@"+domain)
	if status != "failed" || raw != "" {
		t.Fatalf("revocation status=%s SMTP=%s", status, raw)
	}
}

func TestInboxDomainSigningRejectsForeignDomains(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	var calls atomic.Int32
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(context.Context, inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
		calls.Add(1)
		return inboxDomainSigningResponse{Decision: "allow"}, nil
	})
	provisionInboxSigningTestDomain(t, rig, rig.did, "foreign.example.test", "claim", "foreign")
	status, raw := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "member@foreign.example.test")
	if status != "failed" || raw != "" || calls.Load() != 0 {
		t.Fatalf("foreign domain status=%s calls=%d SMTP=%s", status, calls.Load(), raw)
	}
}

func TestInboxDomainSigningConfigurationIsOptIn(t *testing.T) {
	dir := t.TempDir()
	provision := filepath.Join(dir, "provision")
	authority := filepath.Join(dir, "authority")
	for file, value := range map[string]string{provision: strings.Repeat("p", 32), authority: strings.Repeat("a", 32)} {
		if err := os.WriteFile(file, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	alias, _ := startInboxAliasAuthority(t, decideAlias("allow"))
	for _, tc := range []struct {
		name    string
		cfg     RelayConfig
		alias   bool
		valid   bool
		enabled bool
	}{
		{name: "off", valid: true},
		{name: "partial", cfg: RelayConfig{InboxDomainProvisionTokenFile: provision}},
		{name: "no alias authority", cfg: RelayConfig{InboxDomainProvisionTokenFile: provision, InboxDomainSigningTokenFile: authority, InboxDomainSigningSocket: filepath.Join(dir, "sign.sock")}},
		{name: "relative socket", cfg: RelayConfig{InboxDomainProvisionTokenFile: provision, InboxDomainSigningTokenFile: authority, InboxDomainSigningSocket: "sign.sock"}, alias: true},
		{name: "same credential", cfg: RelayConfig{InboxDomainProvisionTokenFile: provision, InboxDomainSigningTokenFile: provision, InboxDomainSigningSocket: filepath.Join(dir, "sign.sock")}, alias: true},
		{name: "admin credential", cfg: RelayConfig{AdminToken: strings.Repeat("p", 32), InboxDomainProvisionTokenFile: provision, InboxDomainSigningTokenFile: authority, InboxDomainSigningSocket: filepath.Join(dir, "sign.sock")}, alias: true},
		{name: "on", cfg: RelayConfig{InboxDomainProvisionTokenFile: provision, InboxDomainSigningTokenFile: authority, InboxDomainSigningSocket: filepath.Join(dir, "sign.sock")}, alias: true, valid: true, enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &submissionHandler{}
			if tc.alias {
				h.inboxAliasSenders = alias
			}
			err := h.configureInboxDomainSigning(&tc.cfg)
			if (err == nil) != tc.valid || (h.inboxDomainSigning != nil) != tc.enabled {
				t.Fatalf("err=%v enabled=%v", err, h.inboxDomainSigning != nil)
			}
			if h.inboxDomainSigning != nil {
				t.Cleanup(h.inboxDomainSigning.Close)
			}
		})
	}
}

func TestInboxDomainProvisioningUsesAuthorityScope(t *testing.T) {
	const claim = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rig := newInboxAliasRig(t)
	var allow atomic.Bool
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(_ context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
		if in.DID != aliasTestActor || in.Domain != "inbox-only.example.test" || in.ClaimID != claim || in.Purpose != "provision" {
			return inboxDomainSigningResponse{}, errors.New("wrong provisioning scope")
		}
		if !allow.Load() {
			return inboxDomainSigningResponse{Decision: "refuse"}, nil
		}
		return inboxDomainSigningResponse{Decision: "allow"}, nil
	})
	api := admin.NewComplete(rig.store, "admin-token", "relay.example.test", nil, nil)
	api.SetInboxDomainProvisionToken(strings.Repeat("p", 32))
	api.SetInboxDomainProvisionAuthorizer(func(ctx context.Context, did, domain, claim string) error {
		return rig.h.authorizeInboxDomainSigning(ctx, did, domain, claim, "provision")
	})
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/internal/inbox/v1/domains/provision", strings.NewReader(`{"did":"`+aliasTestActor+`","domain":"inbox-only.example.test","claim_id":"`+claim+`"}`))
		r.Header.Set("Authorization", "Bearer "+strings.Repeat("p", 32))
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	if got := request(); got.Code != http.StatusForbidden {
		t.Fatalf("refused provisioning: %d %s", got.Code, got.Body)
	}
	allow.Store(true)
	first := request()
	if first.Code != http.StatusOK {
		t.Fatalf("provisioning: %d %s", first.Code, first.Body)
	}
	if retry := request(); retry.Code != http.StatusOK || retry.Body.String() != first.Body.String() {
		t.Fatalf("provisioning retry: %d %s", retry.Code, retry.Body)
	}
	var public struct {
		Selector string                               `json:"selector"`
		Records  []struct{ Name, Type, Value string } `json:"dns_records"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &public); err != nil {
		t.Fatal(err)
	}
	keys, err := rig.store.GetInboxDomainSigningKeys(t.Context(), aliasTestActor, "inbox-only.example.test", claim)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := relay.DKIMKeysFromStored(keys.Selector, keys.RSA, keys.Ed)
	if err != nil {
		t.Fatal(err)
	}
	if public.Selector != signing.Selector || len(public.Records) != 2 || public.Records[0].Name != signing.RSASelectorName()+"._domainkey.inbox-only.example.test" || public.Records[0].Value != signing.RSADNSRecord() || public.Records[1].Value != signing.EdDNSRecord() {
		t.Fatalf("public records do not match stored keys: %+v", public)
	}
}

func TestInboxDomainRotationBeforeReleaseRetries(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	const domain = "inbox-only.example.test"
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "claim", "inboxone")
	var calls atomic.Int32
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(context.Context, inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
		if calls.Add(1) == 3 {
			if err := rig.store.ReleaseInboxDomain(t.Context(), aliasTestActor, domain, "claim"); err != nil {
				return inboxDomainSigningResponse{}, err
			}
			_, err := rig.store.ProvisionInboxDomain(t.Context(), aliasTestActor, domain, "rotated", func() (relaystore.DomainSigningKeys, error) { return generateInboxSigningTestKeys("inboxtwo") })
			if err != nil {
				return inboxDomainSigningResponse{}, err
			}
		}
		return inboxDomainSigningResponse{Decision: "allow"}, nil
	})
	status, raw := sendInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "member@"+domain, 1)
	if status != "retry" || raw != "" {
		t.Fatalf("rotation during release status=%s SMTP=%s", status, raw)
	}
	status, raw = sendInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "member@"+domain, 2)
	if status != "accepted" || !strings.Contains(raw, "s=inboxtwor;") {
		t.Fatalf("rotated retry status=%s SMTP=%s", status, raw)
	}
}

func TestInboxOnlyMemberUsesInboxRelayAuthorization(t *testing.T) {
	rig := newInboxWarmingTestRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, allowInboxDomainSigning)
	verified := verifiedLabelsClient()
	rig.h.labelChecker = relay.NewLabelChecker("http://labeler.invalid", &http.Client{Transport: &stubRoundTripper{fn: func(r *http.Request) *http.Response {
		if r.URL.Query().Get("uriPatterns") != rig.did {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"labels":[]}`))}
		}
		response, err := verified.Transport.RoundTrip(r)
		if err != nil {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("unavailable"))}
		}
		return response
	}}})
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, "inbox-only.example.test", "claim", "inboxone")
	status, raw := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", "member@inbox-only.example.test")
	if status != "accepted" || raw == "" {
		t.Fatalf("Inbox-only member status=%s SMTP=%s", status, raw)
	}
}

func TestInboxDomainSigningRequiresVerifiedMailbox(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, allowInboxDomainSigning)
	if _, _, err := rig.h.lookupPDSActor(t.Context(), aliasTestActor, nil); !errors.Is(err, errInvalidPDSSender) {
		t.Fatalf("missing Inbox mailbox: %v", err)
	}
}

func TestInboxDomainSigningMixedCaseSendAndRelease(t *testing.T) {
	rig := newInboxAliasRig(t)
	const domain = "inbox-only.example.test"
	const sender = "Alice@INBOX-only.Example.test"
	var calls atomic.Int32
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, func(_ context.Context, in inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
		if in.DID != aliasTestActor || in.Sender != sender {
			return inboxAliasSenderResponse{Decision: "refuse"}, nil
		}
		return inboxAliasSenderResponse{Decision: "allow"}, nil
	})
	rig.h.inboxDomainSigning = startInboxSigningAuthority(t, func(ctx context.Context, in inboxDomainSigningRequest) (inboxDomainSigningResponse, error) {
		if in.Domain != domain {
			return inboxDomainSigningResponse{}, errors.New("domain was not normalized")
		}
		calls.Add(1)
		return allowInboxDomainSigning(ctx, in)
	})
	provisionInboxSigningTestDomain(t, rig, aliasTestActor, domain, "claim", "inboxone")
	status, raw := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", sender)
	if status != "accepted" || !strings.Contains(raw, "d="+domain+";") || !strings.Contains(raw, "From: "+sender) || calls.Load() != 3 {
		t.Fatalf("mixed-case send/release status=%s authority calls=%d SMTP=%s", status, calls.Load(), raw)
	}
}
