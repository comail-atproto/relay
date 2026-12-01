// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
	"github.com/golang-jwt/jwt/v5"
)

func TestBuildersDomainGateUsesRelayPolicyAndAccountOwnership(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("builders-only", verifier)
	secret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(secret)
	now := time.Now()
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"},
		Subject: "did:plc:founder", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []*relaystore.Member{
		{DID: "did:plc:ordinary", Status: relaystore.StatusActive},
		{DID: "did:plc:founder", Status: relaystore.StatusActive},
		{DID: "did:plc:override", Status: relaystore.StatusActive},
	} {
		if err := relaystoretest.InsertMember(t.Context(), store, member); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := relaystoretest.SetFoundingMember(t.Context(), store, "did:plc:founder"); err != nil {
		t.Fatal(err)
	}
	limit := 5
	if _, err := relaystoretest.SetMemberDomainCap(t.Context(), store, "did:plc:override", &limit); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, subject, target, proof, ua string
		status, cap                              int
	}{
		{"ordinary", "GET", "ordinary", "ordinary", "", "test-browser", 200, 1},
		{"founder without flags", "GET", "founder", "founder", "", "test-browser", 200, 3},
		{"operator override", "GET", "override", "override", "", "test-browser", 200, 5},
		{"before signup", "GET", "new", "new", "", "test-browser", 200, 1},
		{"foreign account", "GET", "ordinary", "founder", "", "test-browser", 403, 0},
		{"missing session", "GET", "", "founder", "", "test-browser", 401, 0},
		{"membership proof only", "GET", "", "founder", assertion, "test-browser", 401, 0},
		{"wrong browser", "GET", "founder", "founder", "", "another-browser", 401, 0},
		{"read only", "POST", "founder", "founder", "", "test-browser", 403, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var session string
			if tc.subject != "" {
				session, err = issuer.Issue("did:plc:"+tc.subject, tc.subject+".test", "", "test-browser", sessions.FlowEnrollAuth)
				if err != nil {
					t.Fatal(err)
				}
			}
			r := httptest.NewRequest(tc.method, "/admin/account/member/did:plc:"+tc.target+"/domain-gate", nil)
			r.Header.Set("Authorization", "Bearer builders-only")
			r.Header.Set("X-Comail-Account-Session", session)
			r.Header.Set("X-Comail-Membership-Assertion", tc.proof)
			r.Header.Set("User-Agent", tc.ua)
			w := httptest.NewRecorder()
			api.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if tc.status != 200 {
				return
			}
			var response map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			var cap int
			var reason string
			if err := json.Unmarshal(response["domainCap"], &cap); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(response["reason"], &reason); err != nil {
				t.Fatal(err)
			}
			if len(response) != 2 || cap != tc.cap || strings.TrimSpace(reason) == "" {
				t.Fatalf("gate = %s, want only cap %d and reason", w.Body.String(), tc.cap)
			}
		})
	}
}
