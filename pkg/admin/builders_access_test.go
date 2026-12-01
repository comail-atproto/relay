// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersCredentialRequiresSignedAccountOwnership(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	for _, did := range []string{"did:plc:alice", "did:plc:bob"} {
		if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	token, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, session, ua string
		want              int
	}{
		{"/admin/account/member/did:plc:alice", token, "test-browser", 200},
		{"/admin/account/member/did:plc:bob", token, "test-browser", 403},
		{"/admin/account/member/did:plc:alice", "", "test-browser", 401},
		{"/admin/account/member/did:plc:alice", token, "other-browser", 401},
		{"/admin/members", token, "test-browser", 403},
		{"/admin/stats", token, "test-browser", 403},
		{"/admin/migrate-dkim-encryption", token, "test-browser", 403},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Header.Set("Authorization", "Bearer builders-only")
		r.Header.Set("X-Comail-Account-Session", tc.session)
		r.Header.Set("User-Agent", tc.ua)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d: %s", tc.path, w.Code, tc.want, w.Body.String())
		}
	}
}

func TestBuildersDerivedTokenRotationPreservesAccountScope(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetPrevAdminToken("previous-admin-token")
	api.SetBuildersAccess(BuildersAPIToken("current-admin-token"), verifier)
	for _, did := range []string{"did:plc:alice", "did:plc:bob"} {
		if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	issue := func(did string, flow sessions.FlowType, ttl time.Duration) string {
		t.Helper()
		token, err := issuer.IssueWithTTL(did, "alice.test", "", "test-browser", flow, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	valid := issue("did:plc:alice", sessions.FlowEnrollAuth, time.Hour)
	foreign := issue("did:plc:bob", sessions.FlowEnrollAuth, time.Hour)
	wrongFlow := issue("did:plc:alice", sessions.FlowOperator, time.Hour)
	expired := issue("did:plc:alice", sessions.FlowEnrollAuth, time.Nanosecond)
	time.Sleep(2 * time.Millisecond)

	request := func(bearer, session, path string) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("X-Comail-Account-Session", session)
		r.Header.Set("User-Agent", "test-browser")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	ownPath := "/builders/v1/admin/account/member/did:plc:alice"
	foreignPath := "/builders/v1/admin/account/member/did:plc:bob"
	operatorPath := "/builders/v1/admin/stats"
	tokens := []struct {
		name  string
		value string
	}{
		{name: "current", value: BuildersAPIToken("current-admin-token")},
		{name: "previous", value: BuildersAPIToken("previous-admin-token")},
	}
	for _, tc := range tokens {
		t.Run(tc.name, func(t *testing.T) {
			if got := request(tc.value, valid, ownPath); got != http.StatusOK {
				t.Errorf("own account status = %d, want 200", got)
			}
			if got := request(tc.value, foreign, ownPath); got != http.StatusForbidden {
				t.Errorf("foreign session status = %d, want 403", got)
			}
			if got := request(tc.value, valid, foreignPath); got != http.StatusForbidden {
				t.Errorf("foreign account status = %d, want 403", got)
			}
			for name, session := range map[string]string{
				"missing":    "",
				"wrong flow": wrongFlow,
				"expired":    expired,
			} {
				if got := request(tc.value, session, ownPath); got != http.StatusUnauthorized {
					t.Errorf("%s session status = %d, want 401", name, got)
				}
			}
			if got := request(tc.value, valid, operatorPath); got != http.StatusForbidden {
				t.Errorf("operator endpoint status = %d, want 403", got)
			}
		})
	}

	api.SetPrevAdminToken("")
	if got := request(BuildersAPIToken("previous-admin-token"), valid, ownPath); got != http.StatusUnauthorized {
		t.Errorf("previous token after overlap clear = %d, want 401", got)
	}
	if got := request(BuildersAPIToken("current-admin-token"), valid, ownPath); got != http.StatusOK {
		t.Errorf("current token after overlap clear = %d, want 200", got)
	}
	if got := BuildersAPIToken(""); got != "" {
		t.Errorf("empty admin secret derived token %q, want empty", got)
	}
}

func TestBuildersDomainResponseContainsPublicRecordsOnly(t *testing.T) {
	keys, err := relay.GenerateDKIMKeys("testselector")
	if err != nil {
		t.Fatal(err)
	}
	rsa, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}
	domain := &relaystore.MemberDomain{Domain: "alice.test", DID: "did:plc:alice", APIKeyHash: []byte("private-hash"), DKIMSelector: keys.Selector, DKIMRSAPriv: rsa, DKIMEdPriv: ed}
	response := buildersDomain(domain)
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"DKIMRSAPriv", "DKIMEdPriv", "APIKeyHash"} {
		if _, present := fields[name]; present {
			t.Errorf("private field %s remains in the wire contract", name)
		}
	}
	if response.DKIMRSARecord != keys.RSADNSRecord() || response.DKIMEdRecord != keys.EdDNSRecord() {
		t.Fatal("public DNS records changed")
	}
	if len(domain.DKIMRSAPriv) == 0 {
		t.Fatal("scrubbing changed stored key material")
	}
}

func TestBuildersMembershipProofIsReadOnlyAndSubjectBound(t *testing.T) {
	api, _ := testAccountAPI(t)
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	proof, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: "did:plc:alice", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute))}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/admin/account/member/did:plc:alice", 401},
		{"GET", "/admin/account/member/did:plc:bob", 401},
		{"DELETE", "/admin/account/member/did:plc:alice", 401},
		{"GET", "/admin/stats", 401},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Authorization", "Bearer builders-only")
		r.Header.Set("X-Comail-Membership-Assertion", proof)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

func TestBuildersMembershipProofReturnsOnlyMembershipFields(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	proof, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    "comail-bulwark",
		Audience:  jwt.ClaimStrings{"comail-builders-membership"},
		Subject:   "did:plc:alice",
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	member := &relaystore.Member{
		DID:                "did:plc:alice",
		Status:             relaystore.StatusActive,
		ContactEmail:       "private-contact@example.test",
		PendingEmail:       "private-pending@example.test",
		EmailVerifyToken:   "private-token-hash",
		EmailVerifyExpires: now.Add(time.Hour),
		SuspendReason:      "private-suspension-reason",
		Plan:               "private-plan",
		SendCount:          123,
		HourlyLimit:        45,
		DailyLimit:         678,
	}
	if err := relaystoretest.InsertMember(context.Background(), store, member); err != nil {
		t.Fatal(err)
	}
	request := func(session, assertion string) *httptest.ResponseRecorder {
		path := "/admin/account/member/did:plc:alice"
		if assertion != "" {
			path = "/admin/account/builders-membership"
		}
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer builders-only")
		r.Header.Set("X-Comail-Account-Session", session)
		r.Header.Set("X-Comail-Membership-Assertion", assertion)
		r.Header.Set("User-Agent", "test-browser")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}

	assertionResponse := request("", proof)
	if assertionResponse.Code != 200 {
		t.Fatalf("membership assertion status = %d, want 200: %s", assertionResponse.Code, assertionResponse.Body.String())
	}
	var membershipFields map[string]json.RawMessage
	if err := json.Unmarshal(assertionResponse.Body.Bytes(), &membershipFields); err != nil {
		t.Fatalf("decode membership response: %v", err)
	}
	if len(membershipFields) != 2 || len(membershipFields["did"]) == 0 || len(membershipFields["enrolled"]) == 0 {
		t.Fatalf("membership assertion returned %d fields, want only did and enrolled", len(membershipFields))
	}
	for _, field := range []string{"ContactEmail", "PendingEmail", "EmailVerifyToken", "EmailVerifyExpires", "SuspendReason", "Plan", "SendCount", "HourlyLimit", "DailyLimit"} {
		if _, ok := membershipFields[field]; ok {
			t.Errorf("membership assertion exposed %s", field)
		}
	}

	session, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	accountResponse := request(session, "")
	if accountResponse.Code != 200 {
		t.Fatalf("signed account session status = %d, want 200: %s", accountResponse.Code, accountResponse.Body.String())
	}
	var accountFields map[string]json.RawMessage
	if err := json.Unmarshal(accountResponse.Body.Bytes(), &accountFields); err != nil {
		t.Fatalf("decode account response: %v", err)
	}
	for _, field := range []string{"ContactEmail", "PendingEmail", "EmailVerifyExpires", "SuspendReason", "Plan", "SendCount", "HourlyLimit", "DailyLimit"} {
		if _, ok := accountFields[field]; !ok {
			t.Errorf("signed account session omitted own-account field %s", field)
		}
	}
}

func TestBuildersMembershipProjectionRetainsApprovedModeAfterProofExpiry(t *testing.T) {
	api, store := testAccountAPI(t)
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID:          "did:plc:alice",
		Status:       relaystore.StatusActive,
		ContactEmail: "private-contact@example.test",
		PendingEmail: "private-pending@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	proof, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    "comail-bulwark",
		Audience:  jwt.ClaimStrings{"comail-builders-membership"},
		Subject:   "did:plc:alice",
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/admin/account/builders-membership", nil)
	r.Header.Set("Authorization", "Bearer builders-only")
	r.Header.Set("X-Comail-Membership-Assertion", proof)
	if !api.requireAuth(httptest.NewRecorder(), r) {
		t.Fatal("valid membership assertion was rejected")
	}

	// Model the proof expiring after authorization but before the store response.
	// The response projection must use the auth mode already bound to this request.
	api.SetBuildersMembershipSecret(nil)
	w := httptest.NewRecorder()
	api.handleBuildersMembership(w, r)
	if w.Code != 200 {
		t.Fatalf("membership response status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode membership response: %v", err)
	}
	if len(fields) != 2 || len(fields["did"]) == 0 || len(fields["enrolled"]) == 0 {
		t.Fatalf("membership assertion returned %d fields after proof expiry, want only did and enrolled", len(fields))
	}
}

func TestBuildersRejectsUnlistedMemberRoutes(t *testing.T) {
	api, _ := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	token, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, suffix string }{
		{"POST", "domains"}, {"DELETE", "signup-contact"}, {"POST", "future-admin-operation"},
		{"GET", "api-keys/nested"}, {"PUT", ""},
	} {
		request := httptest.NewRequest(tc.method, "/admin/account/member/did:plc:alice/"+tc.suffix, nil)
		request.Header.Set("X-Comail-Account-Session", token)
		request.Header.Set("User-Agent", "test-browser")
		recorder := httptest.NewRecorder()
		if api.authorizeBuilders(recorder, request) {
			t.Errorf("unlisted route accepted: %s %s", tc.method, tc.suffix)
		}
	}
}

func TestBuildersAllowsOnlyOwnedMarqueReadActions(t *testing.T) {
	api, _ := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	token, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, subject, suffix string
		want                    bool
	}{
		{"GET", "did:plc:alice", "marque-purchases", true},
		{"POST", "did:plc:alice", "marque-probe", true},
		{"POST", "did:plc:alice", "marque-purchases", false},
		{"GET", "did:plc:alice", "marque-probe", false},
		{"GET", "did:plc:bob", "marque-purchases", false},
		{"POST", "did:plc:bob", "marque-probe", false},
	} {
		request := httptest.NewRequest(tc.method, "/admin/account/member/"+tc.subject+"/"+tc.suffix, nil)
		request.Header.Set("X-Comail-Account-Session", token)
		request.Header.Set("User-Agent", "test-browser")
		w := httptest.NewRecorder()
		got := api.authorizeBuilders(w, request)
		if got != tc.want {
			t.Errorf("authorize %s %s: got %v want %v status=%d", tc.method, request.URL.Path, got, tc.want, w.Code)
		}
	}
}

func TestBuildersV1KeepsAccountOwnershipAndAdvertisesVersion(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	const did = "did:plc:versioned-owner"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	session, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/builders/v1/admin/account/member/" + did, session, 200},
		{"/builders/v1/admin/account/member/did:plc:foreign", session, 403},
		{"/builders/v1/admin/account/member/" + did, "", 401},
		{"/builders/v1/admin/members", session, 403},
		{"/builders/v2/admin/account/member/" + did, session, 404},
	} {
		request := httptest.NewRequest("GET", tc.path, nil)
		request.Header.Set("Authorization", "Bearer builders-only")
		request.Header.Set("X-Comail-Account-Session", tc.token)
		request.Header.Set("User-Agent", "browser")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, response.Code, tc.want)
		}
		if response.Code == 200 && response.Header().Get("X-Comail-Builders-API-Version") != "1" {
			t.Error("versioned API omitted its contract version")
		}
	}
}

func TestBuildersV1MemberProjectionExcludesVerificationMaterial(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	const did = "did:plc:member-projection"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, EmailVerifyToken: "private-token-hash"}); err != nil {
		t.Fatal(err)
	}
	session, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/builders/v1/admin/account/member/"+did, nil)
	request.Header.Set("Authorization", "Bearer builders-only")
	request.Header.Set("X-Comail-Account-Session", session)
	request.Header.Set("User-Agent", "browser")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status %d: %s", response.Code, response.Body.String())
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	if _, present := fields["EmailVerifyToken"]; present {
		t.Fatal("verification hash remains in the account wire contract")
	}
}

func TestBuildersInboundWebhookReadsExcludeSigningSecret(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:webhook-owner"
	seedAliasMember(t, store, did, "owner.test")
	endpoint := &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: "https://example.com/webhook", PayloadMode: relaystore.InboundPayloadModeForm}
	id, secret, err := store.CreateInboundWebhookEndpoint(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" {
		t.Fatal("fixture did not create a signing secret")
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	session, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", fmt.Sprintf("/%d", id)} {
		request := httptest.NewRequest("GET", "/builders/v1/admin/account/member/"+did+"/inbound-webhooks"+suffix, nil)
		request.Header.Set("Authorization", "Bearer builders-only")
		request.Header.Set("X-Comail-Account-Session", session)
		request.Header.Set("User-Agent", "browser")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != 200 {
			t.Fatalf("webhook metadata status %d", response.Code)
		}
		if strings.Contains(response.Body.String(), "HMACSecret") || strings.Contains(response.Body.String(), secret) {
			t.Fatal("webhook read exposed its signing secret")
		}
	}
}
func TestScopedAccountBridgeOwnershipAndRotation(t *testing.T) {
	api, store := testAccountAPI(t)
	const current, previous, ua = "test-admin-token", "previous-admin-token", "synthetic-browser"
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	api.SetPrevAdminToken(previous)
	api.SetBuildersAccess(BuildersAPIToken(current), verifier)
	for _, name := range []string{"alice", "bob"} {
		did := "did:plc:" + name
		if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, ContactEmail: "private@example.test", EmailVerifyToken: "private-verification-hash"}); err != nil {
			t.Fatal(err)
		}
		if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{DID: did, Domain: name + ".test", APIKeyHash: []byte("synthetic-key-hash"), DKIMRSAPriv: []byte("synthetic-private-rsa"), DKIMEdPriv: []byte("synthetic-private-ed")}); err != nil {
			t.Fatal(err)
		}
	}
	session, err := issuer.Issue("did:plc:alice", "alice.test", "", ua, sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurpose, err := issuer.Issue("did:plc:alice", "alice.test", "", ua, sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, bearer, cookie, browser string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("X-Comail-Account-Session", cookie)
		r.Header.Set("User-Agent", browser)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	for _, raw := range []string{current, previous} {
		t.Run(raw, func(t *testing.T) {
			for _, tc := range []struct {
				method, path, session, ua string
				status                    int
			}{
				{"GET", "/admin/account/member/did:plc:alice", session, ua, 200},
				{"GET", "/admin/account/member/did:plc:bob", session, ua, 403},
				{"GET", "/admin/account/member/did:plc:alice/domains", session, ua, 200},
				{"GET", "/admin/account/member/did:plc:bob/domains", session, ua, 403},
				{"GET", "/admin/account/domain/alice.test", session, ua, 200},
				{"GET", "/admin/account/domain/bob.test", session, ua, 404},
				{"GET", "/admin/account/member/did:plc:alice", "", ua, 401},
				{"GET", "/admin/account/member/did:plc:alice", session, "foreign-browser", 401},
				{"GET", "/admin/account/member/did:plc:alice", wrongPurpose, ua, 401},
				{"GET", "/admin/account/member/did:plc:alice", "forged-session", ua, 401},
				{"GET", "/admin/members", session, ua, 403},
				{"GET", "/admin/stats", session, ua, 403},
				{"GET", "/admin/account/member/did:plc:alice/unknown", session, ua, 403},
			} {
				t.Run(tc.method+tc.path+tc.session[:min(8, len(tc.session))]+tc.ua, func(t *testing.T) {
					w := request(tc.method, tc.path, BuildersAPIToken(raw), tc.session, tc.ua)
					if w.Code != tc.status {
						t.Fatalf("status %d, want %d", w.Code, tc.status)
					}
				})
			}
			foreign := request("GET", "/admin/account/domain/bob.test", BuildersAPIToken(raw), session, ua)
			missing := request("GET", "/admin/account/domain/missing.test", BuildersAPIToken(raw), session, ua)
			if foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
				t.Fatal("domain response discloses another owner's domain")
			}
		})
	}
	for _, raw := range []string{current, previous} {
		w := request("GET", "/admin/account/member/did:plc:alice", raw, "", ua)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"EmailVerifyToken"`) {
			t.Fatal("raw admin response contract changed")
		}
	}
	for _, bearer := range []string{"", "unrecognized-token", BuildersAPIToken("")} {
		if w := request("GET", "/admin/account/member/did:plc:alice", bearer, session, ua); w.Code != 401 {
			t.Fatalf("untrusted credential status %d", w.Code)
		}
	}
	api.SetPrevAdminToken("")
	if w := request("GET", "/admin/account/member/did:plc:alice", BuildersAPIToken(previous), session, ua); w.Code != 401 {
		t.Fatalf("retired scoped credential status %d", w.Code)
	}
	if w := request("GET", "/admin/account/member/did:plc:alice", BuildersAPIToken(current), session, ua); w.Code != 200 {
		t.Fatalf("current scoped credential status %d", w.Code)
	}
	api.SetPrevAdminToken(previous)
	api.SetBuildersAccess("", nil)
	if w := request("GET", "/admin/account/member/did:plc:alice", BuildersAPIToken(current), session, ua); w.Code != 401 {
		t.Fatalf("disabled bridge status %d", w.Code)
	}
	if w := request("GET", "/admin/account/member/did:plc:alice", BuildersAPIToken(previous), session, ua); w.Code != 401 {
		t.Fatalf("previous credential enabled a disabled bridge: %d", w.Code)
	}
	api.SetBuildersAccess(BuildersAPIToken(current), nil)
	if w := request("GET", "/admin/account/member/did:plc:alice", BuildersAPIToken(current), session, ua); w.Code != 401 {
		t.Fatalf("bridge without verifier status %d", w.Code)
	}

}

func TestBuildersDomainReadRechecksOwnerAfterAuthorization(t *testing.T) {
	api, store := testAccountAPI(t)
	const aliceDID = "did:plc:alice"
	const bobDID = "did:plc:bob"
	const domain = "alice.test"
	const browser = "synthetic-browser"
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	for _, did := range []string{aliceDID, bobDID} {
		if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: aliceDID, Domain: domain, APIKeyHash: []byte("synthetic-key-hash"),
		DKIMRSAPriv: []byte("synthetic-private-rsa"), DKIMEdPriv: []byte("synthetic-private-ed"),
		ContactEmail: "bob-private@example.test", ForwardTo: "bob-forward@example.test",
	}); err != nil {
		t.Fatal(err)
	}
	session, err := issuer.Issue(aliceDID, domain, "", browser, sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/admin/account/domain/"+domain, nil)
	request.Header.Set("Authorization", "Bearer builders-only")
	request.Header.Set("X-Comail-Account-Session", session)
	request.Header.Set("User-Agent", browser)

	ownResponse := httptest.NewRecorder()
	api.ServeHTTP(ownResponse, request.Clone(t.Context()))
	if ownResponse.Code != http.StatusOK {
		t.Fatalf("own domain status = %d, want 200; body=%s", ownResponse.Code, ownResponse.Body.String())
	}

	authorized := httptest.NewRecorder()
	if !api.authorizeBuilders(authorized, request) {
		t.Fatalf("valid Alice proof was rejected: %s", authorized.Body.String())
	}
	if _, err := relaystoretest.Accounts(store).ExecContext(t.Context(), `UPDATE member_domains SET did = ? WHERE domain = ?`, bobDID, domain); err != nil {
		t.Fatalf("reassign domain: %v", err)
	}

	response := httptest.NewRecorder()
	api.serveGetAccountDomain(response, request, domain)
	if response.Code != http.StatusNotFound {
		t.Fatalf("reassigned domain status = %d, want 404; body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "bob-private@example.test") || strings.Contains(response.Body.String(), "bob-forward@example.test") {
		t.Fatalf("reassigned domain response exposed new owner's data: %s", response.Body.String())
	}

	raw := httptest.NewRequest(http.MethodGet, "/admin/account/domain/"+domain, nil)
	raw.Header.Set("Authorization", "Bearer test-admin-token")
	rawResponse := httptest.NewRecorder()
	api.ServeHTTP(rawResponse, raw)
	if rawResponse.Code != http.StatusOK || !strings.Contains(rawResponse.Body.String(), "bob-private@example.test") {
		t.Fatalf("raw admin domain response changed: status=%d body=%s", rawResponse.Code, rawResponse.Body.String())
	}
}

func TestScopedAccountBridgeReturnsOwnedFieldsWithoutSecrets(t *testing.T) {
	api, store := testAccountAPI(t)
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess(BuildersAPIToken("test-admin-token"), verifier)
	member := &relaystore.Member{DID: "did:plc:alice", ContactEmail: "private@example.test"}
	member.EmailVerified = true
	member.Status = relaystore.StatusNoDomain
	if err := relaystoretest.InsertMember(t.Context(), store, member); err != nil {
		t.Fatal(err)
	}
	keys, err := relay.GenerateDKIMKeys("synthetic-selector")
	if err != nil {
		t.Fatal(err)
	}
	rsa, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}
	domain := &relaystore.MemberDomain{DID: member.DID, Domain: "alice.test", DKIMSelector: keys.Selector, DKIMRSAPriv: rsa, DKIMEdPriv: ed, APIKeyHash: []byte("private-key-hash"), ContactEmail: member.ContactEmail, ForwardTo: "private-forward@example.test"}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, domain); err != nil {
		t.Fatal(err)
	}
	session, err := issuer.Issue(member.DID, "alice.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/admin/account/member/" + member.DID, "/admin/account/member/" + member.DID + "/domains", "/admin/account/domain/alice.test"} {
		t.Run(path, func(t *testing.T) {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Authorization", "Bearer "+BuildersAPIToken("test-admin-token"))
			r.Header.Set("X-Comail-Account-Session", session)
			r.Header.Set("User-Agent", "browser")
			w := httptest.NewRecorder()
			api.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("status %d", w.Code)
			}
			var fields map[string]json.RawMessage
			if strings.HasSuffix(path, "/domains") {
				var rows []map[string]json.RawMessage
				if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 {
					t.Fatal("expected one owned domain")
				}
				fields = rows[0]
			} else if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
				t.Fatal(err)
			}
			if path == "/admin/account/member/"+member.DID {
				if string(fields["DID"]) != `"did:plc:alice"` || string(fields["Status"]) != `"no_domain"` {
					t.Fatal("member response omitted its authenticated identity")
				}
				if string(fields["ContactEmail"]) != `"private@example.test"` {
					t.Fatal("member response omitted its own contact email")
				}
				if _, present := fields["EmailVerifyToken"]; present {
					t.Fatal("member response exposed the email verification token")
				}
			} else {
				for field, want := range map[string]string{"Domain": domain.Domain, "DID": member.DID, "DKIMSelector": keys.Selector, "DKIMRSARecord": keys.RSADNSRecord(), "DKIMEdRecord": keys.EdDNSRecord(), "ContactEmail": member.ContactEmail, "ForwardTo": domain.ForwardTo} {
					var got string
					if json.Unmarshal(fields[field], &got) != nil || got != want {
						t.Errorf("incorrect public domain field %s", field)
					}
				}
				for _, secret := range []string{"DKIMRSAPriv", "DKIMEdPriv", "APIKeyHash"} {
					if _, present := fields[secret]; present {
						t.Errorf("domain response exposed %s", secret)
					}
				}
			}
		})
	}
	stored, err := store.GetMemberDomain(t.Context(), domain.Domain)
	if err != nil || stored == nil || len(stored.DKIMRSAPriv) == 0 || len(stored.APIKeyHash) == 0 {
		t.Fatal("response projection changed stored signing material")
	}
}
