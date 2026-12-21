// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type consoleDNSFixture struct{}

func (consoleDNSFixture) Verify(context.Context, string, []string) dns.Result {
	return dns.Result{SPF: true, DMARC: true, MX: true, MXRecords: []dns.MXRecord{{Host: "mx.owner.test", Preference: 10}}}
}

func TestBuildersDomainStateKeepsSigningKeysPrivate(t *testing.T) {
	api, store := testAccountAPI(t)
	seedAliasMember(t, store, "did:plc:domain-owner", "owner.test")
	seedAliasMember(t, store, "did:plc:foreign", "foreign.test")
	api.SetConsoleDomainDependencies(ConsoleDomainDependencies{DNSVerifier: consoleDNSFixture{}, RelayPublicIP: "192.0.2.1", DKIMDNSCheck: func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult {
		return &relay.DKIMDNSResult{RSAMatch: true, EdMatch: true, RSALookupOK: true, EdLookupOK: true}
	}})
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue("did:plc:domain-owner", "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, domain string
		want           int
	}{{"GET", "owner.test", 200}, {"GET", "foreign.test", 404}, {"GET", "missing.test", 404}, {"POST", "owner.test", 403}} {
		request := httptest.NewRequest(tc.method, "/builders/v1/admin/account/domain/"+tc.domain+"/console-state", nil)
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", proof)
		request.Header.Set("User-Agent", "browser")
		result := httptest.NewRecorder()
		api.ServeHTTP(result, request)
		if result.Code != tc.want {
			t.Fatalf("%s %s: %d want%d: %s", tc.method, tc.domain, result.Code, tc.want, result.Body.String())
		}
		if tc.want != 200 {
			continue
		}
		var body struct {
			Domain, DID, SPFValue, DKIMRSARecord, DKIMEdRecord string
			VerificationChecked, SPFVerified, DMARCVerified    bool
		}
		if err := json.Unmarshal(result.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Domain != "owner.test" || body.DID != "did:plc:domain-owner" || body.SPFValue != "v=spf1 ip4:192.0.2.1 -all" || !body.VerificationChecked || !body.SPFVerified || !body.DMARCVerified {
			t.Fatalf("lost domain verification projection: %+v", body)
		}
		for _, name := range []string{"DKIMRSAPriv", "DKIMEdPriv", "APIKeyHash", "PRIVATE KEY"} {
			if strings.Contains(result.Body.String(), name) {
				t.Fatalf("leaked %s", name)
			}
		}
	}
}

func TestBuildersDMARCRecommendation(t *testing.T) {
	api, store, _, token := newBuildersInboundAPI(t)
	memberDomain := &relaystore.MemberDomain{
		DID: inboundOwnerDID, Domain: "reports.test", ContactEmail: "owner@reports.test",
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "sel",
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, memberDomain); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, rua string }{
		{inboundDomain, "mailto:postmaster@atmos.email"},
		{"reports.test", "mailto:owner@reports.test,mailto:postmaster@atmos.email"},
	} {
		want := "v=DMARC1; p=reject; adkim=r; aspf=r; rua=" + tc.rua
		for _, route := range []string{"console-state", "verify-state"} {
			request := buildersInboundRequest("GET", "/builders/v1/admin/account/domain/"+tc.domain+"/"+route, token, "inbound-browser", "")
			response := httptest.NewRecorder()
			api.ServeHTTP(response, request)
			if response.Code != 200 {
				t.Fatalf("%s: %d %s", route, response.Code, response.Body.String())
			}
			var body struct {
				DMARCValue string
				Records    VerifyStateRecords
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			value := body.DMARCValue
			if route == "verify-state" {
				if body.Records.DMARC == nil {
					t.Fatalf("%s: missing DMARC record", tc.domain)
				}
				value = body.Records.DMARC.ExpectedValue
			}
			if value != want {
				t.Errorf("%s %s = %q, want %q", tc.domain, route, value, want)
			}
		}
	}
}
