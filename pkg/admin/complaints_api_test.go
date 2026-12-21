// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersComplaintHistoryRequiresOwnedDomainAndSession(t *testing.T) {
	api, store := testAccountAPI(t)
	const owner = "did:plc:aaaaaaaabbbbbbbbcccccccc"
	const other = "did:plc:zzzzzzzzyyyyyyyyxxxxxxxx"
	seedAliasMember(t, store, owner, "owner.test")
	seedAliasMember(t, store, other, "other.test")
	if _, err := store.InsertMessage(t.Context(), &relaystore.Message{
		MemberDID: owner, FromAddr: "sender@owner.test", ToAddr: "private@recipient.test",
		MessageID: "<message@relay.test>", CreatedAt: time.Now(), Status: relaystore.MsgSent,
	}); err != nil {
		t.Fatal(err)
	}
	if claimed, _, _, err := store.ProcessFBLReport(t.Context(), owner, "owner.test", "<message@relay.test>",
		"private@recipient.test", "", "abuse", "Yahoo"); err != nil || !claimed {
		t.Fatalf("report = %v, %v, want claimed", claimed, err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped-token", verifier)
	get := func(requestDID, domain, proof string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/member/"+requestDID+"/complaints?domain="+domain, nil)
		r.Header.Set("Authorization", "Bearer scoped-token")
		r.Header.Set("X-Comail-Builders-API-Version", "1")
		r.Header.Set("X-Comail-Account-Session", proof)
		r.Header.Set("User-Agent", "fixture-browser")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, r)
		return rec
	}
	proof, err := issuer.Issue(owner, "owner.test", "", "fixture-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	result := get(owner, "owner.test", proof)
	if result.Code != 200 || !strings.Contains(result.Body.String(), "yahoo") || strings.Contains(result.Body.String(), "@") {
		t.Fatalf("own complaint: %d %s", result.Code, result.Body.String())
	}
	foreign, missing := get(owner, "other.test", proof), get(owner, "missing.test", proof)
	if foreign.Code != 404 || missing.Code != 404 || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign domain: %d %s, missing domain: %d %s", foreign.Code, foreign.Body, missing.Code, missing.Body)
	}
	if rec := get(other, "other.test", proof); rec.Code != 403 {
		t.Fatalf("foreign DID: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(owner, "owner.test", ""); rec.Code != 401 {
		t.Fatalf("missing session: %d %s", rec.Code, rec.Body.String())
	}
}
