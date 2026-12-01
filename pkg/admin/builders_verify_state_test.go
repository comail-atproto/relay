// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersVerifyStateDisclosesChallengeOnlyToMatchingOwner(t *testing.T) {
	api, store := testAccountAPI(t)
	const owner = "did:plc:pending-owner"
	if err := relaystoretest.CreatePendingEnrollment(t.Context(), store, &relaystore.PendingEnrollment{Token: "owner-token", DID: owner, Domain: "pending.test", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.CreatePendingEnrollment(t.Context(), store, &relaystore.PendingEnrollment{Token: "foreign-token", DID: "did:plc:foreign", Domain: "foreign-pending.test", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	seedAliasMember(t, store, "did:plc:foreign", "registered.test")
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue(owner, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		domain, token string
		want          int
		challenge     string
	}{
		{"pending.test", "owner-token", 200, "atmos-verify=owner-token"},
		{"pending.test", "foreign-token", 200, ""},
		{"foreign-pending.test", "foreign-token", 200, ""},
		{"registered.test", "owner-token", 404, ""},
	} {
		request := httptest.NewRequest("GET", "/builders/v1/admin/account/domain/"+tc.domain+"/verify-state?token="+tc.token, nil)
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", proof)
		request.Header.Set("User-Agent", "browser")
		result := httptest.NewRecorder()
		api.ServeHTTP(result, request)
		if result.Code != tc.want {
			t.Fatalf("%s %s: %d want%d", tc.domain, tc.token, result.Code, tc.want)
		}
		if tc.want != 200 {
			continue
		}
		var response struct {
			Phase, Error string
			Records      struct {
				AtmosVerify struct{ ExpectedValue string }
			}
		}
		if err := json.Unmarshal(result.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Phase != "pending" || response.Records.AtmosVerify.ExpectedValue != tc.challenge {
			t.Errorf("wrong pending projection: %+v", response)
		}
		if tc.challenge == "" && response.Error == "" {
			t.Fatal("unusable enrollment lost restart guidance")
		}
	}
}
