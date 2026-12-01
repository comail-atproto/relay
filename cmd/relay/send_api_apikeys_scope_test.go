// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Scope rejections use the minimal rig; accepted sends require the full pipeline.

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// Seed valid DKIM keys with a throwaway legacy hash so named-key tests
// cannot authenticate accidentally through the domain fallback.
func addOwnedDomain(t *testing.T, rig *sendAPITestRig, domain, selector string) {
	t.Helper()
	dkim, err := relay.GenerateDKIMKeys(selector)
	if err != nil {
		t.Fatalf("GenerateDKIMKeys(%s): %v", domain, err)
	}
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(dkim.RSAPriv)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(dkim.EdPriv)
	if err != nil {
		t.Fatalf("marshal Ed25519: %v", err)
	}
	throwaway, err := relay.HashAPIKey("throwaway-domain-hash-" + domain)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), rig.store, &relaystore.MemberDomain{
		DID:          rig.did,
		Domain:       domain,
		APIKeyHash:   throwaway,
		DKIMRSAPriv:  rsaBytes,
		DKIMEdPriv:   edBytes,
		DKIMSelector: selector,
	}); err != nil {
		t.Fatalf("InsertMemberDomain(%s): %v", domain, err)
	}
}

func seedAPIKey(t *testing.T, rig *sendAPITestRig, name, scopeDomain, plaintext string) string {
	t.Helper()
	hash, err := relay.HashAPIKey(plaintext)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}
	id, err := relaystore.NewAPIKeyID()
	if err != nil {
		t.Fatalf("NewAPIKeyID: %v", err)
	}
	if err := relaystoretest.InsertAPIKey(t.Context(), rig.store, &relaystore.APIKey{
		ID:          id,
		MemberDID:   rig.did,
		KeyHash:     hash,
		Name:        name,
		ScopeDomain: scopeDomain,
	}); err != nil {
		t.Fatalf("InsertAPIKey: %v", err)
	}
	return id
}

func sendWithKey(rig *sendAPITestRig, key, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/send?did="+rig.did, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, req)
	return rec
}

func TestSendAPI_DomainScopedKey_CannotSendCrossDomain(t *testing.T) {
	rig := newSendAPITestRig(t)
	const domainB = "beta.example.test"
	addOwnedDomain(t, rig, domainB, "atmos20260202")
	const keyB = "scoped-to-B-key-plaintext-000000"
	seedAPIKey(t, rig, "B key", domainB, keyB)

	body := `{"from":"alice@` + rig.domain + `","to":"x@y.test","subject":"s","text":"t"}`
	rec := sendWithKey(rig, keyB, body)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	gotErr := decodeError(rec.Body.Bytes())
	if gotErr.Code != "SCOPE_FORBIDDEN" {
		t.Errorf("error code = %q, want SCOPE_FORBIDDEN; body=%q", gotErr.Code, rec.Body.String())
	}
	if !strings.Contains(gotErr.Error, domainB) {
		t.Errorf("error %q should name the key's scope domain %q", gotErr.Error, domainB)
	}
}

func TestSendAPI_DomainScopedKey_SendsOwnDomain(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const domainB = "beta.example.test"
	addOwnedDomain(t, rig, domainB, "atmos20260202")
	const keyB = "scoped-to-B-key-plaintext-000000"
	seedAPIKey(t, rig, "B key", domainB, keyB)

	body := `{"from":"alice@` + domainB + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := sendWithKey(rig, keyB, body)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
}

func TestSendAPI_AllDomainsKey_SendsAnyOwnedDomain(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const domainB = "beta.example.test"
	addOwnedDomain(t, rig, domainB, "atmos20260202")
	const keyAll = "all-domains-key-plaintext-0000000"
	seedAPIKey(t, rig, "CI key", "", keyAll)

	for _, dom := range []string{rig.domain, domainB} {
		body := `{"from":"alice@` + dom + `","to":"bob@example.test","subject":"hi","text":"hello"}`
		rec := sendWithKey(rig, keyAll, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("all-domains key send from %s: status = %d, want 200; body=%q", dom, rec.Code, rec.Body.String())
		}
	}
}

func TestSendAPI_AllDomainsKeyCannotBorrowControlFromSiblingDomain(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const domainB = "beta.example.test"
	addOwnedDomain(t, rig, domainB, "atmos20260202")
	const keyAll = "all-domains-control-bound-key-0000"
	seedAPIKey(t, rig, "CI key", "", keyAll)
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{verify: func(_ string, senderDomain string) (bool, string, error) {
		return senderDomain == rig.domain, "atmos-control", nil
	}}

	bodyA := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	if rec := sendWithKey(rig, keyAll, bodyA); rec.Code != http.StatusOK {
		t.Fatalf("controlled domain A: status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	bodyB := `{"from":"alice@` + domainB + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := sendWithKey(rig, keyAll, bodyB)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("uncontrolled domain B: status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "DOMAIN_CONTROL_INVALID" {
		t.Fatalf("error code = %q, want DOMAIN_CONTROL_INVALID", got)
	}
}

func TestSendAPI_AllDomainsKey_CannotSendUnownedDomain(t *testing.T) {
	rig := newSendAPITestRig(t)
	const keyAll = "all-domains-key-plaintext-0000000"
	seedAPIKey(t, rig, "CI key", "", keyAll)

	body := `{"from":"alice@not-mine.test","to":"x@y.test","subject":"s","text":"t"}`
	rec := sendWithKey(rig, keyAll, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "DOMAIN_MISMATCH" {
		t.Errorf("error code = %q, want DOMAIN_MISMATCH; body=%q", got, rec.Body.String())
	}
}

func TestSendAPI_RevokedKey_Rejected(t *testing.T) {
	rig := newSendAPITestRig(t)
	const keyR = "soon-to-be-revoked-key-0000000000"
	id := seedAPIKey(t, rig, "doomed", rig.domain, keyR)
	if err := relaystoretest.RevokeAPIKey(t.Context(), rig.store, rig.did, id); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}

	body := `{"from":"alice@` + rig.domain + `","to":"x@y.test","subject":"s","text":"t"}`
	rec := sendWithKey(rig, keyR, body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "AUTH_FAILED" {
		t.Errorf("error code = %q, want AUTH_FAILED", got)
	}
}

func TestSendAPI_BackfilledLegacyKey_StillAuthenticates(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := sendWithKey(rig, rig.apiKey, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy key send: status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
}

// Revocation must also disable an identical legacy domain hash; otherwise
// the revoked key could authenticate through that fallback.
func TestSendAPI_RevokedBackfilledKey_Rejected(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	ctx := t.Context()

	md, err := rig.store.GetMemberDomain(ctx, rig.domain)
	if err != nil || md == nil {
		t.Fatalf("GetMemberDomain: %v", err)
	}
	id, _ := relaystore.NewAPIKeyID()
	if err := relaystoretest.InsertAPIKey(ctx, rig.store, &relaystore.APIKey{
		ID: id, MemberDID: rig.did, KeyHash: md.APIKeyHash, ScopeDomain: rig.domain, Name: "default (" + rig.domain + ")",
	}); err != nil {
		t.Fatalf("InsertAPIKey: %v", err)
	}

	body := `{"from":"alice@` + rig.domain + `","to":"x@y.test","subject":"s","text":"t"}`
	if rec := sendWithKey(rig, rig.apiKey, body); rec.Code == http.StatusUnauthorized {
		t.Fatalf("pre-revoke: key should authenticate, got 401; body=%q", rec.Body.String())
	}

	if err := relaystoretest.RevokeAPIKey(ctx, rig.store, rig.did, id); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	rec := sendWithKey(rig, rig.apiKey, body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-revoke: revoked backfilled key still authenticates (status=%d) — revocation bypass via member_domains fallback; body=%q", rec.Code, rec.Body.String())
	}
}

func TestEventsAPI_AllDomainsKey_Authenticates(t *testing.T) {
	rig := newSendAPITestRig(t)
	const keyAll = "events-all-domains-key-0000000000"
	seedAPIKey(t, rig, "CI events", "", keyAll)

	req := httptest.NewRequest(http.MethodGet, "/v1/events?did="+rig.did, nil)
	req.Header.Set("Authorization", "Bearer "+keyAll)
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("all-domains key on /v1/events: status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
}

func TestSendAPI_MultipleKeysPerAccount_AllAuthenticate(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const k1 = "first-account-key-plaintext-00000"
	const k2 = "second-account-key-plaintext-0000"
	seedAPIKey(t, rig, "key one", rig.domain, k1)
	seedAPIKey(t, rig, "key two", "", k2)

	for _, key := range []string{k1, k2} {
		body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
		rec := sendWithKey(rig, key, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
		}
	}
}
