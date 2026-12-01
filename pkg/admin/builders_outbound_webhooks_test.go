// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersOutboundWebhooksPreserveOwnershipAndSecretLifecycle(t *testing.T) {
	api, store := testAccountAPI(t)
	seedAliasMember(t, store, "did:plc:hooks-owner", "owner.test")
	seedAliasMember(t, store, "did:plc:hooks-foreign", "foreign.test")
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	request := func(did, method, path, body string) *httptest.ResponseRecorder {
		proof, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, "/builders/v1/admin/account/member/"+did+"/webhooks"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer scoped")
		req.Header.Set("X-Comail-Account-Session", proof)
		req.Header.Set("User-Agent", "browser")
		result := httptest.NewRecorder()
		api.ServeHTTP(result, req)
		return result
	}
	created := request("did:plc:hooks-owner", "POST", "", `{"url":"https://example.com/hook","description":"primary"}`)
	if created.Code != 201 {
		t.Fatalf("create=%d: %s", created.Code, created.Body.String())
	}
	var endpoint struct {
		ID                  int64
		Secret, EventFilter string
	}
	if err := json.Unmarshal(created.Body.Bytes(), &endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.ID == 0 || endpoint.Secret == "" {
		t.Fatal("create lost one-time secret")
	}
	path := fmt.Sprintf("/%d", endpoint.ID)
	for _, suffix := range []string{"", path} {
		result := request("did:plc:hooks-owner", "GET", suffix, "")
		if result.Code != 200 || strings.Contains(result.Body.String(), endpoint.Secret) {
			t.Fatalf("routine read exposed secret: %d", result.Code)
		}
	}
	for _, op := range []struct{ method, suffix string }{{"GET", path}, {"PATCH", path}, {"DELETE", path}, {"POST", path + "/rotate-secret"}, {"GET", path + "/deliveries"}} {
		result := request("did:plc:hooks-foreign", op.method, op.suffix, `{}`)
		if result.Code != 404 {
			t.Errorf("foreign %s %s=%d want404", op.method, op.suffix, result.Code)
		}
	}
	rotated := request("did:plc:hooks-owner", "POST", path+"/rotate-secret", "")
	if rotated.Code != 200 {
		t.Fatalf("rotate=%d", rotated.Code)
	}
	var next struct{ Secret string }
	if err := json.Unmarshal(rotated.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	if next.Secret == "" || next.Secret == endpoint.Secret {
		t.Fatal("rotation did not replace secret")
	}
	for _, body := range []string{`{"url":"http://example.com"}`, `{"url":"https://user:password@example.com"}`} {
		if result := request("did:plc:hooks-owner", "POST", "", body); result.Code != 400 {
			t.Errorf("unsafe URL accepted: %d", result.Code)
		}
	}
}

func TestBuildersWebhookAPIKeyCannotAuthorizeOtherAccountOperations(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:key-owner"
	seedAliasMember(t, store, did, "key-owner.test")
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	key := "test-webhook-sender-key"
	hash, err := relay.HashAPIKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertAPIKey(t.Context(), store, &relaystore.APIKey{ID: "webhook-test-key", MemberDID: did, KeyHash: hash, Name: "webhooks"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, key string
		want      int
	}{
		{"/admin/account/member/" + did + "/webhooks", key, 200},
		{"/admin/account/member/" + did, key, 401},
		{"/admin/account/member/" + did + "/domains", key, 401},
		{"/admin/account/member/did:plc:foreign/webhooks", key, 401},
		{"/admin/account/member/" + did + "/webhooks", "wrong", 401},
	} {
		request := httptest.NewRequest("GET", "/builders/v1"+tc.path, nil)
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Sender-Key", tc.key)
		result := httptest.NewRecorder()
		api.ServeHTTP(result, request)
		if result.Code != tc.want {
			t.Errorf("%s: %d want%d", tc.path, result.Code, tc.want)
		}
	}
}
