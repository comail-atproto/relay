package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
	"github.com/golang-jwt/jwt/v5"
)

func TestBuildersMembershipEndpointReturnsOnlyEnrollmentDecision(t *testing.T) {
	api, store := testAccountAPI(t)
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)

	statuses := []struct {
		status   string
		enrolled bool
	}{
		{relaystore.StatusNoDomain, true},
		{relaystore.StatusPending, true},
		{relaystore.StatusActive, true},
		{relaystore.StatusSuspended, true},
		{relaystore.StatusEmailUnverified, false},
		{"unknown_status", false},
	}
	for i, tc := range statuses {
		did := "did:plc:membership" + string(rune('a'+i))
		if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: did, Status: tc.status, ContactEmail: "private@example.test"}); err != nil {
			t.Fatalf("insert %s member: %v", tc.status, err)
		}
		proof := membershipAssertion(t, secret, did, time.Now())
		r := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/builders-membership", nil)
		r.Header.Set("Authorization", "Bearer builders-only")
		r.Header.Set("X-Comail-Membership-Assertion", proof)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200: %s", tc.status, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Errorf("%s cache control = %q, want private, no-store", tc.status, got)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
			t.Fatalf("decode %s response: %v", tc.status, err)
		}
		if len(fields) != 2 || len(fields["did"]) == 0 || len(fields["enrolled"]) == 0 {
			t.Fatalf("%s response fields = %v, want only did and enrolled", tc.status, fields)
		}
		var got struct {
			DID      string `json:"did"`
			Enrolled bool   `json:"enrolled"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.DID != did || got.Enrolled != tc.enrolled {
			t.Errorf("%s response = %+v", tc.status, got)
		}
	}

	proof := membershipAssertion(t, secret, "did:plc:missing", time.Now())
	r := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/builders-membership", nil)
	r.Header.Set("Authorization", "Bearer builders-only")
	r.Header.Set("X-Comail-Membership-Assertion", proof)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	var missing struct {
		DID      string `json:"did"`
		Enrolled bool   `json:"enrolled"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &missing) != nil || missing.DID != "did:plc:missing" || missing.Enrolled {
		t.Fatalf("missing member response = status %d body %q", w.Code, w.Body.String())
	}
}

func TestBuildersMembershipEndpointDoesNotNeedAccountSessionVerifier(t *testing.T) {
	api, store := testAccountAPI(t)
	api.SetBuildersAccess("builders-only", nil)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: "did:plc:alice", Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/builders-membership", nil)
	r.Header.Set("Authorization", "Bearer builders-only")
	r.Header.Set("X-Comail-Membership-Assertion", membershipAssertion(t, secret, "did:plc:alice", time.Now()))
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestBuildersMembershipEndpointRejectsOtherCredentialsAndBadAssertions(t *testing.T) {
	api, _ := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	accountSession, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	valid := membershipAssertion(t, secret, "did:plc:alice", now)
	wrongIssuer := signedMembershipAssertion(t, secret, jwt.RegisteredClaims{Issuer: "smtp", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: "did:plc:alice", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute))})
	wrongAudience := signedMembershipAssertion(t, secret, jwt.RegisteredClaims{Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"account-api"}, Subject: "did:plc:alice", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute))})
	missingIssuedAt := signedMembershipAssertion(t, secret, jwt.RegisteredClaims{Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: "did:plc:alice", ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute))})
	missingExpiry := signedMembershipAssertion(t, secret, jwt.RegisteredClaims{Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: "did:plc:alice", IssuedAt: jwt.NewNumericDate(now)})
	longLifetime := signedMembershipAssertion(t, secret, jwt.RegisteredClaims{Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: "did:plc:alice", IssuedAt: jwt.NewNumericDate(now.Add(-40 * time.Second)), ExpiresAt: jwt.NewNumericDate(now.Add(30 * time.Second))})
	badDID := membershipAssertion(t, secret, "not-a-did", now)
	tooOld := membershipAssertion(t, secret, "did:plc:alice", now.Add(-2*time.Minute))
	tooLongProof := valid + string(make([]byte, 4096))

	for _, tc := range []struct {
		name, path, authorization, assertion, accountSession string
		method                                               string
		want                                                 int
	}{
		{name: "no service token", path: "/builders/v1/admin/account/builders-membership", assertion: valid, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "raw admin token", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer test-admin-token", assertion: valid, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "no assertion", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "account session only", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", accountSession: accountSession, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "smtp credential only", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer smtp-api-key", method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "smtp credential with assertion", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer smtp-api-key", assertion: valid, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "wrong issuer", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: wrongIssuer, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "wrong audience", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: wrongAudience, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "missing iat", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: missingIssuedAt, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "missing exp", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: missingExpiry, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "long assertion lifetime", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: longLifetime, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "expired assertion", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: tooOld, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "invalid did", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: badDID, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "oversized assertion", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: tooLongProof, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "caller supplied did path", path: "/builders/v1/admin/account/builders-membership/did:plc:alice", authorization: "Bearer builders-only", assertion: valid, method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "post forbidden", path: "/builders/v1/admin/account/builders-membership", authorization: "Bearer builders-only", assertion: valid, method: http.MethodPost, want: http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			if tc.assertion != "" {
				r.Header.Set("X-Comail-Membership-Assertion", tc.assertion)
			}
			if tc.accountSession != "" {
				r.Header.Set("X-Comail-Account-Session", tc.accountSession)
			}
			w := httptest.NewRecorder()
			api.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
				t.Errorf("cache control = %q, want private, no-store", got)
			}
		})
	}
}

func TestBuildersMembershipEndpointReturnsUnavailableWithoutCaching(t *testing.T) {
	api, store := testAccountAPI(t)
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	proof := membershipAssertion(t, secret, "did:plc:alice", time.Now())
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/builders-membership", nil)
	r.Header.Set("Authorization", "Bearer builders-only")
	r.Header.Set("X-Comail-Membership-Assertion", proof)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "membership unavailable\n" {
		t.Fatalf("store failure response = status %d body %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("cache control = %q, want private, no-store", got)
	}
}

func membershipAssertion(t *testing.T, secret []byte, subject string, issuedAt time.Time) string {
	t.Helper()
	return signedMembershipAssertion(t, secret, jwt.RegisteredClaims{
		Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: subject,
		IssuedAt: jwt.NewNumericDate(issuedAt), ExpiresAt: jwt.NewNumericDate(issuedAt.Add(time.Minute)),
	})
}

func signedMembershipAssertion(t *testing.T, secret []byte, claims jwt.RegisteredClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
