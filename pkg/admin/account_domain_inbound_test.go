// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

const (
	inboundOwnerDID = "did:plc:inboundowner"
	inboundOtherDID = "did:plc:inboundother"
	inboundDomain   = "inbound.test"
)

func newBuildersInboundAPI(t *testing.T) (*API, *relaystore.Store, *sessions.Issuer, string) {
	t.Helper()
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-inbound-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	for _, did := range []string{inboundOwnerDID, inboundOtherDID} {
		if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatalf("InsertMember: %v", err)
		}
	}
	if err := relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		DID: inboundOwnerDID, Domain: inboundDomain, APIKeyHash: []byte("test-key-hash"),
		DKIMRSAPriv: []byte("test-rsa-key"), DKIMEdPriv: []byte("test-ed-key"), DKIMSelector: "sel", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	token, err := issuer.Issue(inboundOwnerDID, "owner.test", "", "inbound-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	return api, store, issuer, token
}

func buildersInboundRequest(method, path, token, userAgent, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer builders-only")
	req.Header.Set("X-Comail-Account-Session", token)
	req.Header.Set("User-Agent", userAgent)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestBuildersDomainInboundModeOwnerReadOnly(t *testing.T) {
	api, _, _, token := newBuildersInboundAPI(t)
	path := "/admin/account/domains/" + inboundDomain + "/inbound-mode?did=" + inboundOwnerDID
	request := buildersInboundRequest(http.MethodGet, path, token, "inbound-browser", "")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, request)
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var initial relaystore.DomainInboundState
	if err := json.Unmarshal(w.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode initial state: %v", err)
	}
	if initial.Domain != inboundDomain || initial.DesiredMode != relaystore.InboundModeExternal || initial.Version != 1 {
		t.Fatalf("initial state = %+v", initial)
	}

	body := `{"desiredMode":"forward_all","effectiveMode":"forward_all","transitionStatus":"active","dnsMatchAt":"2026-10-17T14:00:00Z","forwardTo":"dest@example.test","expectedVersion":1,"reason":"owner choice"}`
	w = httptest.NewRecorder()
	adminWrite := buildersInboundRequest(http.MethodPut, path, "", "", body)
	adminWrite.Header.Set("Authorization", "Bearer test-admin-token")
	api.ServeHTTP(w, adminWrite)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT status = %d, want 405: %s", w.Code, w.Body.String())
	}

}

func TestBuildersDomainInboundModeHidesMissingAndForeignDomains(t *testing.T) {
	api, store, _, token := newBuildersInboundAPI(t)
	if err := relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		DID: inboundOtherDID, Domain: "other.test", APIKeyHash: []byte("other-test-key-hash"),
		DKIMRSAPriv: []byte("other-rsa-key"), DKIMEdPriv: []byte("other-ed-key"), DKIMSelector: "sel", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"missing.test", "other.test"} {
		t.Run(domain, func(t *testing.T) {
			path := "/admin/account/domains/" + domain + "/inbound-mode?did=" + inboundOwnerDID
			w := httptest.NewRecorder()
			api.ServeHTTP(w, buildersInboundRequest(http.MethodGet, path, token, "inbound-browser", ""))
			if w.Code != http.StatusNotFound || w.Body.String() != "{\"error\":\"domain_inbound_state_not_found\"}\n" {
				t.Fatalf("status/body = %d/%q, want concealed 404 sentinel", w.Code, w.Body.String())
			}
		})
	}
}

func TestBuildersDomainInboundModeHidesLookupWithoutSession(t *testing.T) {
	api, store, _, _ := newBuildersInboundAPI(t)
	if err := relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		DID: inboundOtherDID, Domain: "other.test", APIKeyHash: []byte("other-test-key-hash"),
		DKIMRSAPriv: []byte("other-rsa-key"), DKIMEdPriv: []byte("other-ed-key"), DKIMSelector: "sel", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("synthetic-inbound-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	proof, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: inboundOwnerDID,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, did string }{
		{inboundDomain, inboundOwnerDID}, {"other.test", inboundOwnerDID}, {"missing.test", inboundOwnerDID},
	} {
		for _, membershipOnly := range []bool{false, true} {
			path := "/admin/account/domains/" + tc.domain + "/inbound-mode?did=" + tc.did
			req := buildersInboundRequest(http.MethodGet, path, "", "inbound-browser", "")
			if membershipOnly {
				req.Header.Set("X-Comail-Membership-Assertion", proof)
			}
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("domain=%s membershipOnly=%t status=%d, want 401", tc.domain, membershipOnly, w.Code)
			}
		}
	}
}

func TestBuildersDomainInboundModeRejectsForeignSessionAndWrongUserAgent(t *testing.T) {
	api, store, issuer, ownerToken := newBuildersInboundAPI(t)
	foreignToken, err := issuer.Issue(inboundOtherDID, "other.test", "", "inbound-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/account/domains/" + inboundDomain + "/inbound-mode?did=" + inboundOwnerDID
	for _, tc := range []struct {
		name, token, userAgent string
		want                   int
	}{
		{"foreign session", foreignToken, "inbound-browser", http.StatusNotFound},
		{"wrong user agent", ownerToken, "other-browser", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			api.ServeHTTP(w, buildersInboundRequest(http.MethodGet, path, tc.token, tc.userAgent, ""))
			if w.Code != tc.want {
				t.Fatalf("status=%d, want %d", w.Code, tc.want)
			}
		})
	}
	foreignWrite := `{"desiredMode":"none","effectiveMode":"none","transitionStatus":"active","expectedVersion":1,"reason":"foreign"}`
	w := httptest.NewRecorder()
	api.ServeHTTP(w, buildersInboundRequest(http.MethodPut, path, foreignToken, "inbound-browser", foreignWrite))
	if w.Code != http.StatusForbidden {
		t.Fatalf("foreign write status=%d, want 403", w.Code)
	}
	state, err := store.GetDomainInboundStateForOwner(context.Background(), inboundDomain, inboundOwnerDID)
	if err != nil || state.Version != 1 {
		t.Fatalf("foreign session changed state: state=%+v err=%v", state, err)
	}
	var events int
	if err := relaystoretest.Accounts(store).QueryRow(`SELECT COUNT(*) FROM domain_inbound_mode_events WHERE domain = ?`, inboundDomain).Scan(&events); err != nil || events != 0 {
		t.Fatalf("foreign write audit events=%d err=%v, want 0", events, err)
	}
}

func TestBuildersDomainInboundModeRejectsMembershipProofAndInvalidRequests(t *testing.T) {
	api, _, _, token := newBuildersInboundAPI(t)
	secret := []byte("synthetic-inbound-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	proof, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: inboundOwnerDID,
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/account/domains/" + inboundDomain + "/inbound-mode?did=" + inboundOwnerDID
	proofRequest := httptest.NewRequest(http.MethodGet, path, nil)
	proofRequest.Header.Set("Authorization", "Bearer builders-only")
	proofRequest.Header.Set("X-Comail-Membership-Assertion", proof)
	proofRequest.Header.Set("User-Agent", "inbound-browser")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, proofRequest)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("membership-only status = %d, want 401", w.Code)
	}

	for _, tc := range []struct {
		name, method, suffix, body string
		status                     int
	}{
		{"wrong subject query", http.MethodGet, "?did=" + inboundOtherDID, "", http.StatusNotFound},
		{"unsupported method", http.MethodPatch, "", "{}", http.StatusForbidden},
		{"extra path segment", http.MethodGet, "/extra?did=" + inboundOwnerDID, "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := "/admin/account/domains/" + inboundDomain + "/inbound-mode" + tc.suffix
			if tc.suffix == "" || !strings.Contains(tc.suffix, "did=") {
				url += "?did=" + inboundOwnerDID
			}
			w := httptest.NewRecorder()
			req := buildersInboundRequest(tc.method, url, token, "inbound-browser", tc.body)
			api.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
		})
	}
}
