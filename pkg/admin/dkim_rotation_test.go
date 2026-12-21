// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type dkimRotationTestRig struct {
	api      *API
	proofFor func(did string) string
	rsaDNS   bool
	edDNS    bool
}

func newDKIMRotationRig(t *testing.T) *dkimRotationTestRig {
	t.Helper()
	api, store := testAccountAPI(t)
	rig := &dkimRotationTestRig{api: api}
	seedAliasMember(t, store, "did:plc:rotate-owner", "rotate.example.com")
	seedAliasMember(t, store, "did:plc:rotate-stranger", "stranger.example.com")

	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	rig.proofFor = func(did string) string {
		proof, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	api.SetConsoleDomainDependencies(ConsoleDomainDependencies{
		Timeout: 5 * time.Second,
		DKIMDNSCheck: func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult {
			return &relay.DKIMDNSResult{RSAMatch: rig.rsaDNS, EdMatch: rig.edDNS}
		},
	})
	return rig
}

func (r *dkimRotationTestRig) ownerRequest(t *testing.T, method, did, path string) (*httptest.ResponseRecorder, dkimRotationResponse) {
	t.Helper()
	req := httptest.NewRequest(method, "/builders/v1"+path, nil)
	req.Header.Set("Authorization", "Bearer scoped")
	req.Header.Set("X-Comail-Account-Session", r.proofFor(did))
	req.Header.Set("User-Agent", "browser")
	rec := httptest.NewRecorder()
	r.api.ServeHTTP(rec, req)
	var resp dkimRotationResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec, resp
}

const (
	rotateDomain   = "/admin/account/domain/rotate.example.com/dkim-rotation"
	rotateOwnerDID = "did:plc:rotate-owner"
)

func ownerRotationPath(action string) string {
	if action == "" {
		return rotateDomain
	}
	return rotateDomain + "/" + action
}

func TestDKIMRotationOwnerStageActivateFlow(t *testing.T) {
	rig := newDKIMRotationRig(t)
	var invalidated []string
	rig.api.consoleDomain.InvalidateDKIMDNS = func(domain string) {
		invalidated = append(invalidated, domain)
	}

	rec, resp := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("stage"))
	if rec.Code != http.StatusOK {
		t.Fatalf("stage status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if resp.State != "staged" || resp.PendingSelector == "" || resp.PendingSelector == "atmos1" {
		t.Fatalf("stage response = %+v", resp)
	}
	if len(resp.PendingRecords) != 2 {
		t.Fatalf("pending records = %d, want 2: %+v", len(resp.PendingRecords), resp.PendingRecords)
	}
	wantNames := map[string]bool{
		resp.PendingSelector + "r._domainkey.rotate.example.com": false,
		resp.PendingSelector + "e._domainkey.rotate.example.com": false,
	}
	for _, record := range resp.PendingRecords {
		if _, ok := wantNames[record.Name]; !ok || record.Type != "TXT" || !strings.Contains(record.Value, "v=DKIM1;") {
			t.Fatalf("bad pending record: %+v", record)
		}
		wantNames[record.Name] = true
	}
	stagedSelector := resp.PendingSelector

	// Partial DNS propagation must not activate.
	rig.rsaDNS, rig.edDNS = true, false
	rec, resp = rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("activate"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("partial activate status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if !resp.RSADNSVerified || resp.EdDNSVerified || resp.State != "staged" {
		t.Fatalf("partial activate response = %+v", resp)
	}
	_, statusResp := rig.ownerRequest(t, http.MethodGet, rotateOwnerDID, ownerRotationPath(""))
	if statusResp.State != "staged" || statusResp.ActiveSelector != "atmos1" {
		t.Fatalf("status after partial activate = %+v", statusResp)
	}
	if len(invalidated) != 0 {
		t.Fatalf("DNS cache invalidated before activation: %v", invalidated)
	}

	// Both records verified: activation switches signing to the new selector.
	rig.edDNS = true
	rec, resp = rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("activate"))
	if rec.Code != http.StatusOK {
		t.Fatalf("activate status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if resp.State != "active" || resp.ActiveSelector != stagedSelector || resp.PreviousSelector != "atmos1" {
		t.Fatalf("activate response = %+v", resp)
	}
	if !slices.Equal(invalidated, []string{"rotate.example.com"}) {
		t.Fatalf("activate DNS invalidation = %v", invalidated)
	}

	// Rollback restores the previous selector.
	rec, resp = rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("rollback"))
	if rec.Code != http.StatusOK || resp.State != "" || resp.ActiveSelector != "atmos1" {
		t.Fatalf("rollback status=%d response=%+v body=%s", rec.Code, resp, rec.Body.String())
	}
	if !slices.Equal(invalidated, []string{"rotate.example.com", "rotate.example.com"}) {
		t.Fatalf("activate and rollback DNS invalidations = %v", invalidated)
	}
}

func TestDKIMRotationRejectsStrangerAndRequiresDNS(t *testing.T) {
	rig := newDKIMRotationRig(t)

	// A different member's session cannot rotate someone else's domain.
	rec, _ := rig.ownerRequest(t, http.MethodPost, "did:plc:rotate-stranger", ownerRotationPath("stage"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("stranger stage status = %d, want 404", rec.Code)
	}

	// No session at all is unauthorized.
	req := httptest.NewRequest(http.MethodPost, "/builders/v1"+ownerRotationPath("stage"), nil)
	req.Header.Set("Authorization", "Bearer scoped")
	rec2 := httptest.NewRecorder()
	rig.api.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("no-session stage status = %d, want 401", rec2.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/builders/v1"+ownerRotationPath("stage"), nil)
	req.Header.Set("X-Comail-Account-Session", rig.proofFor(rotateOwnerDID))
	req.Header.Set("User-Agent", "browser")
	rec2 = httptest.NewRecorder()
	rig.api.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("session-only stage status = %d, want 401", rec2.Code)
	}
}

func TestDKIMRotationActivationUsesOneDNSCheck(t *testing.T) {
	rig := newDKIMRotationRig(t)
	if rec, _ := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("stage")); rec.Code != http.StatusOK {
		t.Fatalf("stage status = %d, body=%s", rec.Code, rec.Body.String())
	}
	checks := 0
	rig.api.consoleDomain.DKIMDNSCheck = func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult {
		checks++
		return &relay.DKIMDNSResult{RSAMatch: true, EdMatch: checks > 1}
	}
	rec, resp := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("activate"))
	if rec.Code != http.StatusConflict || resp.Error != sentinelDKIMRotationDNSPending ||
		!resp.RSADNSVerified || resp.EdDNSVerified || checks != 1 || len(resp.PendingRecords) != 2 {
		t.Fatalf("activation status=%d checks=%d response=%+v", rec.Code, checks, resp)
	}
}

func TestDKIMRotationActivationRejectsReplacedStagedKeys(t *testing.T) {
	rig := newDKIMRotationRig(t)
	if rec, _ := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("stage")); rec.Code != http.StatusOK {
		t.Fatalf("stage status = %d, body=%s", rec.Code, rec.Body.String())
	}
	rig.api.consoleDomain.DKIMDNSCheck = func(ctx context.Context, domain string, keys *relay.DKIMKeys) *relay.DKIMDNSResult {
		if err := rig.api.store.RollbackDKIMRotation(ctx, rotateOwnerDID, domain); err != nil {
			t.Fatal(err)
		}
		// Restaging can reuse the selector, but the keys have changed.
		if err := rig.api.store.StageDKIMRotation(ctx, rotateOwnerDID, domain, relaystore.DomainSigningKeys{
			Selector: keys.Selector, RSA: []byte("replacement RSA"), Ed: []byte("replacement Ed25519"),
		}); err != nil {
			t.Fatal(err)
		}
		return &relay.DKIMDNSResult{RSAMatch: true, EdMatch: true}
	}
	rec, resp := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("activate"))
	if rec.Code != http.StatusConflict || resp.Error != sentinelDKIMRotationStagedKeysChanged {
		t.Fatalf("activation status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	rot, err := rig.api.store.GetDKIMRotation(t.Context(), rotateOwnerDID, "rotate.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if rot.State != relaystore.DKIMRotationStateStaged || rot.ActiveSelector != "atmos1" || string(rot.PendingRSA) != "replacement RSA" {
		t.Fatalf("rotation state = %q, active selector = %q", rot.State, rot.ActiveSelector)
	}
}

func TestDKIMRotationRetireTooSoonRejected(t *testing.T) {
	rig := newDKIMRotationRig(t)
	rig.rsaDNS, rig.edDNS = true, true

	if rec, _ := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("stage")); rec.Code != http.StatusOK {
		t.Fatalf("stage status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("activate")); rec.Code != http.StatusOK {
		t.Fatalf("activate status = %d, body=%s", rec.Code, rec.Body.String())
	}
	rec, _ := rig.ownerRequest(t, http.MethodPost, rotateOwnerDID, ownerRotationPath("retire"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("early retire status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
}

func TestDKIMRotationOperatorFlow(t *testing.T) {
	rig := newDKIMRotationRig(t)
	rig.rsaDNS, rig.edDNS = true, true

	do := func(method, path string) (*httptest.ResponseRecorder, dkimRotationResponse) {
		rec := httptest.NewRecorder()
		rig.api.ServeHTTP(rec, authedRequest(method, path, nil))
		var resp dkimRotationResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return rec, resp
	}

	rec, resp := do(http.MethodPost, "/admin/domain-dkim-rotation/rotate.example.com/stage")
	if rec.Code != http.StatusOK || resp.State != "staged" {
		t.Fatalf("operator stage status=%d resp=%+v body=%s", rec.Code, resp, rec.Body.String())
	}
	rec, resp = do(http.MethodPost, "/admin/domain-dkim-rotation/rotate.example.com/activate")
	if rec.Code != http.StatusOK || resp.State != "active" {
		t.Fatalf("operator activate status=%d resp=%+v body=%s", rec.Code, resp, rec.Body.String())
	}

	rec, _ = do(http.MethodPost, "/admin/domain-dkim-rotation/missing.example.com/stage")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("operator stage missing domain status = %d, want 404", rec.Code)
	}

	// Without the admin token the operator surface refuses.
	req := httptest.NewRequest(http.MethodPost, "/admin/domain-dkim-rotation/rotate.example.com/rollback", nil)
	rec2 := httptest.NewRecorder()
	rig.api.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated operator rollback status = %d, want 401", rec2.Code)
	}
}
