// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersRecoveryProofKeepsExistingOwnAccountAccess(t *testing.T) {
	api, store := testAccountAPI(t)
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	const owner = "did:plc:recovery-owner"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: owner, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flow     sessions.FlowType
		path, ua string
		ttl      time.Duration
		want     int
	}{
		{sessions.FlowRecovery, "/builders/v1/admin/account/member/" + owner, "browser", 15 * time.Minute, 200},
		{sessions.FlowRecovery, "/builders/v1/admin/account/member/did:plc:other", "browser", 15 * time.Minute, 403},
		{sessions.FlowRecovery, "/builders/v1/admin/stats", "browser", 15 * time.Minute, 403},
		{sessions.FlowRecovery, "/builders/v1/admin/account/member/" + owner, "other", 15 * time.Minute, 401},
		{sessions.FlowRecovery, "/builders/v1/admin/account/member/" + owner, "browser", time.Nanosecond, 401},
		{sessions.FlowOperator, "/builders/v1/admin/account/member/" + owner, "browser", 15 * time.Minute, 401},
		{sessions.FlowInboxSignup, "/builders/v1/admin/account/member/" + owner, "browser", 15 * time.Minute, 401},
		{sessions.FlowSignupAttest, "/builders/v1/admin/account/member/" + owner, "browser", 15 * time.Minute, 401},
		{sessions.FlowConsoleHandoff, "/builders/v1/admin/account/member/" + owner, "browser", 15 * time.Minute, 401},
	} {
		proof, err := issuer.IssueWithTTL(owner, "owner.example", "sender.example", "browser", tc.flow, tc.ttl)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, tc.path, nil)
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", proof)
		request.Header.Set("User-Agent", tc.ua)
		result := httptest.NewRecorder()
		api.ServeHTTP(result, request)
		if result.Code != tc.want {
			t.Errorf("%s %s UA=%s: %d want%d", tc.flow, tc.path, tc.ua, result.Code, tc.want)
		}
		if len(result.Result().Cookies()) != 0 {
			t.Error("private account API renewed a browser cookie")
		}
	}
}
