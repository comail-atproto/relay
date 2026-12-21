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

func TestBuildersWebhookSenderKeyRequiresAccountWideScope(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:sender-scope"
	seedAliasMember(t, store, did, "sender-scope.test")
	_, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)

	const (
		allDomainsKey   = "all-domains-sender-key"
		domainScopedKey = "domain-scoped-sender-key"
	)
	for _, k := range []struct{ id, key, scope string }{
		{"all-domains", allDomainsKey, ""},
		{"domain-scoped", domainScopedKey, "sender-scope.test"},
	} {
		hash, err := relay.HashAPIKey(k.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := relaystoretest.InsertAPIKey(t.Context(), store, &relaystore.APIKey{
			ID: k.id, MemberDID: did, KeyHash: hash, Name: "webhooks", ScopeDomain: k.scope,
		}); err != nil {
			t.Fatal(err)
		}
	}

	base := "/admin/account/member/" + did + "/webhooks"
	request := func(method, path, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/builders/v1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer scoped")
		req.Header.Set("X-Comail-Sender-Key", key)
		result := httptest.NewRecorder()
		api.ServeHTTP(result, req)
		return result
	}

	const createBody = `{"url":"https://example.com/hook"}`
	created := request("POST", base, allDomainsKey, createBody)
	if created.Code != 201 {
		t.Fatalf("all-domains create = %d: %s", created.Code, created.Body.String())
	}
	var endpoint struct {
		ID     int64
		Secret string
	}
	if err := json.Unmarshal(created.Body.Bytes(), &endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.ID == 0 || endpoint.Secret == "" {
		t.Fatal("create lost its one-time secret")
	}
	listed := request("GET", base, allDomainsKey, "")
	if listed.Code != 200 || strings.Contains(listed.Body.String(), endpoint.Secret) {
		t.Fatalf("routine read exposed the secret or failed: %d %s", listed.Code, listed.Body.String())
	}

	// Delivery history references its endpoint, so use a separate endpoint for replay.
	deliveryEndpointID, err := store.CreateWebhookEndpoint(t.Context(), &relaystore.WebhookEndpoint{
		MemberDID: did,
		URL:       "https://example.com/delivery",
		Secret:    endpoint.Secret,
		Active:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	deliveryID, err := store.EnqueueWebhookDelivery(t.Context(), &relaystore.WebhookDelivery{
		EndpointID:     deliveryEndpointID,
		MemberDID:      did,
		EventType:      relaystore.WebhookEventMessageBounced,
		Payload:        []byte(`{"type":"message.bounced"}`),
		IdempotencyKey: "test-delivery",
	})
	if err != nil {
		t.Fatal(err)
	}
	detail := fmt.Sprintf("%s/%d", base, endpoint.ID)
	deliveryList := fmt.Sprintf("%s/%d/deliveries", base, deliveryEndpointID)
	delivery := base + "/deliveries/" + deliveryID
	type operation struct {
		method, path, body string
		want               int
	}
	operations := []operation{
		{"GET", detail, "", 200},
		{"PATCH", detail, `{"description":"updated"}`, 200},
		{"GET", deliveryList, "", 200},
		{"GET", delivery, "", 200},
		{"GET", base + "/deliveries/unknown-delivery", "", 404},
		{"POST", delivery + "/replay", "", 202},
		{"POST", detail + "/rotate-secret", "", 200},
	}

	for _, op := range append(operations,
		operation{"GET", base, "", 200},
		operation{"POST", base, createBody, 201},
		operation{"DELETE", detail, "", 204},
	) {
		if got := request(op.method, op.path, domainScopedKey, op.body).Code; got != 401 {
			t.Errorf("domain-scoped %s %s = %d, want 401", op.method, op.path, got)
		}
	}
	for _, op := range operations {
		if got := request(op.method, op.path, allDomainsKey, op.body).Code; got != op.want {
			t.Errorf("all-domains %s %s = %d, want %d", op.method, op.path, got, op.want)
		}
	}
	if got := request("GET", detail, allDomainsKey, "").Code; got != 200 {
		t.Fatalf("rejected delete removed the endpoint: %d", got)
	}
	if got := request("DELETE", detail, allDomainsKey, "").Code; got != 204 {
		t.Errorf("all-domains delete = %d, want 204", got)
	}
}
