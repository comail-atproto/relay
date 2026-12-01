// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestConfigureAdminTokenRotationScopesBothBuildersTokens(t *testing.T) {
	store := newTestStore(t)
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: "did:plc:alice", Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	session, err := issuer.Issue("did:plc:alice", "alice.test", "", "test-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	api := admin.NewComplete(store, "current-admin-token", "relay.test", nil, nil)
	configureAdminTokenRotation(api, "current-admin-token", "previous-admin-token", verifier)
	reverseAPI := admin.NewComplete(store, "current-admin-token", "relay.test", nil, nil)
	reverseAPI.SetBuildersAccess(admin.BuildersAPIToken("current-admin-token"), verifier)
	reverseAPI.SetPrevAdminToken("previous-admin-token")

	request := func(api *admin.API, bearer string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/member/did:plc:alice", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Comail-Account-Session", session)
		req.Header.Set("User-Agent", "test-browser")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, tc := range []struct {
		name string
		api  *admin.API
	}{
		{name: "previous then current", api: api},
		{name: "current then previous", api: reverseAPI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, adminToken := range []string{"current-admin-token", "previous-admin-token"} {
				if got := request(tc.api, admin.BuildersAPIToken(adminToken)); got != http.StatusOK {
					t.Errorf("%s derived token status = %d, want 200", adminToken, got)
				}
			}
		})
	}

	configureAdminTokenRotation(api, "current-admin-token", "", verifier)
	if got := request(api, admin.BuildersAPIToken("previous-admin-token")); got != http.StatusUnauthorized {
		t.Errorf("previous derived token after clearing overlap = %d, want 401", got)
	}
	if got := request(api, admin.BuildersAPIToken("current-admin-token")); got != http.StatusOK {
		t.Errorf("current derived token after clearing overlap = %d, want 200", got)
	}
	if got := request(api, admin.BuildersAPIToken("")); got != http.StatusUnauthorized {
		t.Errorf("empty admin secret derived token status = %d, want 401", got)
	}
	api.SetBuildersAccess("", verifier)
	for _, adminToken := range []string{"current-admin-token", "previous-admin-token"} {
		if got := request(api, admin.BuildersAPIToken(adminToken)); got != http.StatusUnauthorized {
			t.Errorf("%s derived token after disabling Builders access = %d, want 401", adminToken, got)
		}
	}
}
