// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersRecoveryCannotManageAccount(t *testing.T) {
	api, _ := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue("did:plc:owner", "owner.test", "", "browser", sessions.FlowRecovery)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ method, suffix string }{
		{"POST", "regenerate-key"}, {"POST", "api-keys"}, {"POST", "api-keys/revoke"},
		{"POST", "test-send"}, {"POST", "force-reverify"}, {"POST", "pending-delete"},
		{"POST", "deletion"}, {"POST", "deletion/cancel"}, {"POST", "webhooks"},
		{"GET", "api-keys"}, {"GET", "data-export"}, {"GET", "domains"},
	} {
		t.Run(route.method+route.suffix, func(t *testing.T) {
			r := httptest.NewRequest(route.method, "/admin/account/member/did:plc:owner/"+route.suffix, nil)
			r.Header.Set("Authorization", "Bearer scoped")
			r.Header.Set("X-Comail-Account-Session", proof)
			r.Header.Set("User-Agent", "browser")
			w := httptest.NewRecorder()
			if api.requireAuth(w, r) || w.Code != http.StatusForbidden {
				t.Fatalf("allowed=%t status=%d; want forbidden", w.Code == 200, w.Code)
			}
		})
	}
}

// Every listed route must pass through the scoped service credential and bind
// its owner. Adding an entry automatically adds these security assertions.
func TestBuildersRouteInventoryOwnershipAndMethods(t *testing.T) {
	api, store := testAccountAPI(t)
	const owner = "did:plc:aaaaaaaabbbbbbbbcccccccc"
	const foreign = "did:plc:zzzzzzzzyyyyyyyyxxxxxxxx"
	seedAliasMember(t, store, owner, "owner.test")
	seedAliasMember(t, store, foreign, "foreign.test")
	if err := relaystoretest.CreatePendingEnrollment(t.Context(), store, &relaystore.PendingEnrollment{Token: "pending-token", DID: owner, Domain: "pending.test", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue(owner, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	foreignProof, err := issuer.Issue(foreign, "foreign.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	recoveryProof, err := issuer.Issue(owner, "owner.test", "", "browser", sessions.FlowRecovery)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range buildersRoutes {
		t.Run(route.method+" "+route.pattern, func(t *testing.T) {
			path := strings.NewReplacer("{did}", owner, "{domain}", "owner.test", "{id}", "1", "{delivery}", "delivery-id", "{token}", "pending-token").Replace(route.pattern)
			if route.scope == buildersScopeInboundDomain {
				path += "?did=" + owner
			}
			for _, tc := range []struct {
				name, method, proof string
				allow               bool
				status              int
			}{
				{"owner", route.method, proof, true, 200},
				{"foreign DID", route.method, foreignProof, false, 0},
				{"unlisted method", "OPTIONS", proof, false, 403},
				{"recovery", route.method, recoveryProof, route.recovery, 403},
			} {
				r := httptest.NewRequest(tc.method, path, nil)
				r.Header.Set("Authorization", "Bearer scoped")
				r.Header.Set("X-Comail-Account-Session", tc.proof)
				r.Header.Set("User-Agent", "browser")
				w := httptest.NewRecorder()
				if got := api.requireAuth(w, r); got != tc.allow {
					t.Fatalf("%s allowed=%t status=%d body=%s", tc.name, got, w.Code, w.Body)
				}
				if !tc.allow && (tc.status != 0 && w.Code != tc.status || tc.status == 0 && w.Code != 403 && w.Code != 404) {
					t.Fatalf("%s status=%d", tc.name, w.Code)
				}
			}
		})
	}
}
