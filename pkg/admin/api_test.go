// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func testAdminAPI(t *testing.T) (*API, *relaystore.Store) {
	t.Helper()
	store := preparedAdminStore(t)

	api := New(store, "test-admin-token", "atmos.email")
	return api, store
}

func TestMemberStatus(t *testing.T) {
	api, store := testAdminAPI(t)

	did := "did:plc:statustest22222222222222"
	// Enroll a member first
	now := time.Now().UTC()
	relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID:         did,
		Status:      "active",
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		Domain:       "example.com",
		DID:          did,
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "sel1",
		CreatedAt:    now,
	})

	req := httptest.NewRequest("GET", "/admin/member/"+did, nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp MemberStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.DID != did {
		t.Errorf("DID = %q", resp.DID)
	}
	if resp.Status != "active" {
		t.Errorf("Status = %q, want active", resp.Status)
	}
}

func TestMemberStatusNotFound(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest("GET", "/admin/member/did:plc:nonexistent2222222222222", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestStatsEndpoint(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest("GET", "/admin/stats", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}

	var resp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if _, ok := resp["members"]; !ok {
		t.Error("response missing 'members' field")
	}
}

func TestListMembers(t *testing.T) {
	api, store := testAdminAPI(t)
	ctx := context.Background()

	// Empty list
	req := httptest.NewRequest("GET", "/admin/members", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("empty list: status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var emptyResp struct {
		Members []MemberStatusResponse `json:"members"`
	}
	if err := json.NewDecoder(w.Body).Decode(&emptyResp); err != nil {
		t.Fatal(err)
	}
	if len(emptyResp.Members) != 0 {
		t.Errorf("expected 0 members, got %d", len(emptyResp.Members))
	}

	// Add two members
	now := time.Now().UTC()
	for i, did := range []string{"did:plc:listtest111111111111111", "did:plc:listtest222222222222222"} {
		relaystoretest.InsertMember(ctx, store, &relaystore.Member{
			DID:         did,
			Status:      relaystore.StatusActive,
			HourlyLimit: 100,
			DailyLimit:  1000,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
		relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
			Domain:       fmt.Sprintf("list%d.example.com", i),
			DID:          did,
			APIKeyHash:   []byte("hash"),
			DKIMRSAPriv:  []byte("rsa"),
			DKIMEdPriv:   []byte("ed"),
			DKIMSelector: "sel1",
			CreatedAt:    now,
		})
	}

	// List with members
	req = httptest.NewRequest("GET", "/admin/members", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("list: status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Members []MemberStatusResponse `json:"members"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Members) != 2 {
		t.Fatalf("expected 2 members, got %d", len(resp.Members))
	}
	if resp.Members[0].DID != "did:plc:listtest111111111111111" {
		t.Errorf("first member DID = %q", resp.Members[0].DID)
	}
	if len(resp.Members[0].Domains) != 1 || resp.Members[0].Domains[0].Domain != "list0.example.com" {
		t.Errorf("first member domains = %v", resp.Members[0].Domains)
	}
	if resp.Members[1].DID != "did:plc:listtest222222222222222" {
		t.Errorf("second member DID = %q", resp.Members[1].DID)
	}
}

func TestListMembersUnauthorized(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest("GET", "/admin/members", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestListMembersMethodNotAllowed(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest("POST", "/admin/members", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

// TestLabelBypassRoutesRemoved confirms the retired label-bypass admin
// API endpoints are no longer reachable. POST, DELETE, and GET all
// return 404 (or 405 for the member-action path) — no live code may
// add, remove, or list bypass entries.
func TestLabelBypassRoutesRemoved(t *testing.T) {
	api, _ := testAdminAPI(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/admin/member/did:web:example.com/bypass-labels"},
		{http.MethodDelete, "/admin/member/did:web:example.com/bypass-labels"},
		{http.MethodGet, "/admin/bypass-labels"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: status=%d, want 404 or 405 (bypass routes must be gone)", tc.method, tc.path, w.Code)
		}
	}
}

// Verify that the API key returned from enrollment actually works for verification
// --- DNS-TXT self-service enrollment tests ---
//
// Replaces the earlier sign-the-nonce flow. The self-service wizard now:
//   1. POSTs {did, domain} to /admin/enroll-start and receives a token
//      + "publish this at _atmos-enroll.<domain>" instructions.
//   2. User publishes the TXT record at their registrar.
//   3. POSTs {token} to /admin/enroll; the server re-resolves the TXT
//      and, on match, creates the member.
//
// Tests below drive that flow end-to-end using a fakeLookuper instead of
// real DNS.

// --- Member self-serve status tests ---

func enrollWithAPIKey(t *testing.T, store *relaystore.Store, did, domain string) string {
	t.Helper()
	apiKey, err := relay.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	hash, err := relay.HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("hash api key: %v", err)
	}
	now := time.Now().UTC()
	relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID:         did,
		Status:      "active",
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   hash,
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "sel1",
		CreatedAt:    now,
	})
	return apiKey
}

func selfStatusReq(did, apiKey string) *http.Request {
	req := httptest.NewRequest("GET", "/member/status?did="+did, nil)
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	return req
}

func TestSelfStatusSuccess(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:aaaaaaaabbbbbbbbcccccccc"
	apiKey := enrollWithAPIKey(t, store, did, "example.com")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.DID != did {
		t.Errorf("DID = %q, want %q", resp.DID, did)
	}
	if resp.Status != "active" {
		t.Errorf("Status = %q, want active", resp.Status)
	}
	if len(resp.Domains) != 1 || resp.Domains[0] != "example.com" {
		t.Errorf("Domains = %v, want [example.com]", resp.Domains)
	}
	if resp.Safety == nil || !resp.Safety.SendingAllowed || resp.Safety.Source != "relay" {
		t.Errorf("Safety = %+v, want clear relay-only policy when Osprey is disabled", resp.Safety)
	}
}

type fakeSafetyPolicyProvider struct {
	policy *relay.LabelPolicy
	err    error
	onGet  func()
}

func (f fakeSafetyPolicyProvider) GetPolicyAuthoritative(context.Context, string) (*relay.LabelPolicy, error) {
	if f.onGet != nil {
		f.onGet()
	}
	return f.policy, f.err
}

func TestSelfStatusIncludesEffectiveOspreySafetyPolicy(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:ssssssssaaaaaaaaffffffff"
	apiKey := enrollWithAPIKey(t, store, did, "safety.example")
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
		Suspended: true, SuspendReason: "auto_suspended by T&S rules",
		HourlyLimitMultiplier: 0.5,
	}})

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil {
		t.Fatal("Safety is nil")
	}
	if resp.Safety.SendingAllowed || resp.Safety.ReasonCode != "osprey_auto_suspended" {
		t.Errorf("Safety = %+v", resp.Safety)
	}
	if resp.Safety.HourlyLimitMultiplier != 0.5 {
		t.Errorf("HourlyLimitMultiplier = %v, want 0.5", resp.Safety.HourlyLimitMultiplier)
	}
}

func TestSelfStatusUsesAuthoritativeOspreyPolicy(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:aaaaaaaaaaaaaaaabe5xzofd"
	apiKey := enrollWithAPIKey(t, store, did, "authoritative-status.example")

	var mode atomic.Int32
	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{"labels":{}}`))
		case 1:
			_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(ospreyAPI.Close)
	api.SetSafetyPolicyProvider(relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client()))

	readStatus := func() *MemberSafetyStatus {
		t.Helper()
		w := httptest.NewRecorder()
		api.ServeHTTP(w, selfStatusReq(did, apiKey))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
		}
		var resp MemberSelfStatusResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp.Safety
	}

	if safety := readStatus(); safety == nil || !safety.SendingAllowed {
		t.Fatalf("initial safety = %+v, want allowed", safety)
	}
	mode.Store(1)
	if safety := readStatus(); safety == nil || safety.SendingAllowed || safety.ReasonCode != "osprey_auto_suspended" {
		t.Fatalf("post-suspension safety = %+v, want authoritative block", safety)
	}
	mode.Store(2)
	if safety := readStatus(); safety == nil || safety.SendingAllowed || !safety.Temporary || safety.ReasonCode != "osprey_unavailable" {
		t.Fatalf("outage safety = %+v, want authoritative unavailable state", safety)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("Osprey requests = %d, want one live query per status request", got)
	}
}

func TestSelfStatusShowsEnterpriseDomainSprayExceptionAsAllowed(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:eeeeeeeeaaaaaaaaffffffff"
	apiKey := enrollWithAPIKey(t, store, did, "enterprise-safety.example")
	if _, err := relaystoretest.SetMemberAccountClassAudited(context.Background(), store, did,
		relaystore.AccountClassEnterprise, "test", "test", "approved sender"); err != nil {
		t.Fatalf("SetMemberAccountClassAudited: %v", err)
	}
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
		DomainSpraySuspended:  true,
		SuspendReason:         "recipient-domain-spray safety rule",
		HourlyLimitMultiplier: 1,
	}})

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil || !resp.Safety.SendingAllowed || resp.Safety.State != "clear" || resp.Safety.ReasonCode != "osprey_domain_spray_suspended" {
		t.Errorf("Safety = %+v, want visible enterprise exception", resp.Safety)
	}
}

func TestSelfStatusRechecksRelayStateAfterAuthoritativeOspreyQuery(t *testing.T) {
	tests := []struct {
		name       string
		prepare    func(*testing.T, *relaystore.Store, string)
		mutate     func(*testing.T, *relaystore.Store, string)
		policy     *relay.LabelPolicy
		wantReason string
	}{
		{
			name: "account suspended during query",
			mutate: func(t *testing.T, store *relaystore.Store, did string) {
				if err := relaystoretest.UpdateMemberStatus(t.Context(), store, did, relaystore.StatusSuspended, "concurrent suspension"); err != nil {
					t.Fatalf("UpdateMemberStatus: %v", err)
				}
			},
			policy:     &relay.LabelPolicy{HourlyLimitMultiplier: 1},
			wantReason: "account_suspended",
		},
		{
			name: "deletion requested during query",
			mutate: func(t *testing.T, store *relaystore.Store, did string) {
				if _, err := relaystoretest.CreateDeletionRequest(t.Context(), store, did, "member request", time.Now().UTC(), 24*time.Hour); err != nil {
					t.Fatalf("CreateDeletionRequest: %v", err)
				}
			},
			policy:     &relay.LabelPolicy{HourlyLimitMultiplier: 1},
			wantReason: "account_pending_deletion",
		},
		{
			name: "enterprise exception revoked during query",
			prepare: func(t *testing.T, store *relaystore.Store, did string) {
				if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassEnterprise, "test", "test", "grant exception"); err != nil {
					t.Fatalf("grant enterprise class: %v", err)
				}
			},
			mutate: func(t *testing.T, store *relaystore.Store, did string) {
				if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassStandard, "test", "test", "revoke exception"); err != nil {
					t.Fatalf("revoke enterprise class: %v", err)
				}
			},
			policy: &relay.LabelPolicy{
				DomainSpraySuspended: true, HourlyLimitMultiplier: 1,
			},
			wantReason: "osprey_domain_spray_suspended",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api, store := testAdminAPI(t)
			did := "did:plc:racequeryaaaaaaaaaaaaaaa"
			apiKey := enrollWithAPIKey(t, store, did, "status-race.example")
			if tc.prepare != nil {
				tc.prepare(t, store, did)
			}
			api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{
				policy: tc.policy,
				onGet:  func() { tc.mutate(t, store, did) },
			})

			w := httptest.NewRecorder()
			api.ServeHTTP(w, selfStatusReq(did, apiKey))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
			}
			var resp MemberSelfStatusResponse
			if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.Safety == nil || resp.Safety.SendingAllowed || resp.Safety.ReasonCode != tc.wantReason {
				t.Fatalf("Safety = %+v, want blocked reason %q", resp.Safety, tc.wantReason)
			}
		})
	}
}

func TestSelfStatusReportsTemporarySafetyCheckFailure(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:uuuuuuuuaaaaaaaaffffffff"
	apiKey := enrollWithAPIKey(t, store, did, "unavailable.example")
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{err: relay.ErrOspreyColdCache})

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil || resp.Safety.SendingAllowed || !resp.Safety.Temporary || resp.Safety.ReasonCode != "osprey_unavailable" {
		t.Errorf("Safety = %+v", resp.Safety)
	}
}

func TestSelfStatusTypedNilOptionalOspreyDoesNotPanic(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:ccccccccddddddddeeeeeeee"
	apiKey := enrollWithAPIKey(t, store, did, "optional-osprey.example")
	var disabled *relay.OspreyEnforcer
	api.SetSafetyPolicyProvider(disabled)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil || !resp.Safety.SendingAllowed {
		t.Fatalf("Safety = %+v, want clear disabled-provider policy", resp.Safety)
	}
}

func TestSelfStatusSuspended(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:ddddddddeeeeeeeeffffffff"
	apiKey := enrollWithAPIKey(t, store, did, "suspended.com")
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
		HourlyLimitMultiplier: 1,
	}})

	relaystoretest.UpdateMemberStatus(context.Background(), store, did, relaystore.StatusSuspended, "high bounce rate")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp MemberSelfStatusResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Status != "suspended" {
		t.Errorf("Status = %q, want suspended", resp.Status)
	}
	if resp.SuspendReason != "high bounce rate" {
		t.Errorf("SuspendReason = %q, want 'high bounce rate'", resp.SuspendReason)
	}
	if resp.Safety == nil || resp.Safety.SendingAllowed || resp.Safety.Source != "relay" || resp.Safety.ReasonCode != "account_suspended" {
		t.Errorf("Safety = %+v, want effective relay account block", resp.Safety)
	}
}

func TestSelfStatusSuspendedWithoutOspreyProvider(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:aaaaaaaaaaaaaaaaujyuqfqo"
	apiKey := enrollWithAPIKey(t, store, did, "disabled-osprey-suspended.com")
	relaystoretest.UpdateMemberStatus(context.Background(), store, did, relaystore.StatusSuspended, "operator suspension")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil || resp.Safety.SendingAllowed || resp.Safety.Source != "relay" || resp.Safety.ReasonCode != "account_suspended" {
		t.Errorf("Safety = %+v, want relay suspension even without Osprey", resp.Safety)
	}
}

func TestSelfStatusReportsDeletionCooldownAsBlocked(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:aaaaaaaabbbbbbbbcccccccc"
	apiKey := enrollWithAPIKey(t, store, did, "deletion.example")
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
		HourlyLimitMultiplier: 1,
	}})
	if _, err := relaystoretest.CreateDeletionRequest(context.Background(), store, did, "member request", time.Now().UTC(), 24*time.Hour); err != nil {
		t.Fatalf("CreateDeletionRequest: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, apiKey))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	var resp MemberSelfStatusResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Safety == nil || resp.Safety.SendingAllowed || resp.Safety.Source != "relay" || resp.Safety.ReasonCode != "account_pending_deletion" {
		t.Errorf("Safety = %+v, want deletion cooldown block", resp.Safety)
	}
}

func TestSelfStatusBadAPIKey(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:gggggggghhhhhhhhiiiiiiii"
	enrollWithAPIKey(t, store, did, "example.com")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq(did, "wrong-key"))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestSelfStatusMissingAuth(t *testing.T) {
	api, _ := testAdminAPI(t)

	// No DID, no auth header
	req := httptest.NewRequest("GET", "/member/status", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("no params: status = %d, want 400", w.Code)
	}

	// DID but no auth header
	req = httptest.NewRequest("GET", "/member/status?did=did:plc:aaaaaaaabbbbbbbbcccccccc", nil)
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("did only: status = %d, want 401", w.Code)
	}
}

func TestSelfStatusNotFoundReturns401(t *testing.T) {
	// Unknown DID returns 401 (not 404) to prevent member existence oracle.
	api, _ := testAdminAPI(t)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq("did:plc:jjjjjjjjkkkkkkkkllllllll", "somekey"))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (not 404 — prevents enumeration)", w.Code)
	}
}

func TestSelfStatusInvalidDID(t *testing.T) {
	api, _ := testAdminAPI(t)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, selfStatusReq("notadid", "somekey"))

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func deliverabilityReq(did, apiKey string) *http.Request {
	req := httptest.NewRequest("GET", "/member/deliverability?did="+did, nil)
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	return req
}

func TestSelfDeliverabilitySuccess(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:deliveraaaaaaaaaaaaaaaaa"
	apiKey := enrollWithAPIKey(t, store, did, "example.com")

	// Seed some messages
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		_, _ = store.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: "x@example.com", ToAddr: "y@z.com",
			MessageID: fmt.Sprintf("<m%d>", i), Status: relaystore.MsgSent, CreatedAt: now,
		})
	}
	_, _ = store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: did, FromAddr: "x@example.com", ToAddr: "y@z.com",
		MessageID: "<b1>", Status: relaystore.MsgBounced, SMTPCode: 550, CreatedAt: now,
	})
	_, _ = store.InsertFeedbackEvent(ctx, &relaystore.FeedbackEvent{
		MemberDID: did, EventType: "complaint", CreatedAt: now,
	})

	w := httptest.NewRecorder()
	api.ServeHTTP(w, deliverabilityReq(did, apiKey))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	var resp struct {
		Sent14d       int64   `json:"sent_14d"`
		Bounced14d    int64   `json:"bounced_14d"`
		Complaints14d int64   `json:"complaints_14d"`
		BounceRate    float64 `json:"bounce_rate"`
		DailySends    []int64 `json:"daily_sends"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Sent14d != 6 {
		t.Errorf("Sent14d = %d, want 6 (5 sent + 1 bounced)", resp.Sent14d)
	}
	if resp.Bounced14d != 1 {
		t.Errorf("Bounced14d = %d, want 1", resp.Bounced14d)
	}
	if resp.Complaints14d != 1 {
		t.Errorf("Complaints14d = %d, want 1", resp.Complaints14d)
	}
	if resp.BounceRate != 1.0/6.0 {
		t.Errorf("BounceRate = %f, want %f", resp.BounceRate, 1.0/6.0)
	}
	if len(resp.DailySends) != 14 {
		t.Errorf("DailySends len = %d, want 14", len(resp.DailySends))
	}
}

func TestSelfDeliverabilityBadAPIKey(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:deliverbbbbbbbbbbbbbbbbb"
	enrollWithAPIKey(t, store, did, "example.com")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, deliverabilityReq(did, "wrong-key"))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestSelfDeliverabilityMissingAuth(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest("GET", "/member/deliverability?did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

// --- forward_to admin endpoints ---

func TestAdminDomainUnpause(t *testing.T) {
	api, store := testAdminAPI(t)
	const domain = "paused.example.test"
	enrollWithAPIKey(t, store, "did:plc:unpauseadminaaaaaaaaa", domain)
	if err := store.PauseDomain(t.Context(), domain, "bounce threshold"); err != nil {
		t.Fatalf("pause domain: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/domain/"+domain+"/unpause", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("POST status = %d, want 204; body: %s", w.Code, w.Body.String())
	}
	if _, _, paused, err := store.GetDomainPauseInfo(t.Context(), domain); err != nil {
		t.Fatalf("get pause info: %v", err)
	} else if paused {
		t.Fatal("domain remains paused after admin unpause")
	}
}

func TestAdminDomainUnpauseRequiresAdminAuth(t *testing.T) {
	api, store := testAdminAPI(t)
	const domain = "paused.example.test"
	enrollWithAPIKey(t, store, "did:plc:unpauseauthaaaaaaaaaa", domain)

	req := httptest.NewRequest(http.MethodPost, "/admin/domain/"+domain+"/unpause", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestAdminDomainUnpauseUnknownDomain(t *testing.T) {
	api, _ := testAdminAPI(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/domain/missing.example.test/unpause", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body: %s", w.Code, w.Body.String())
	}
}

// --- Multi-domain enrollment limit ---

// --- /admin/sender-reputation ---

func newSenderReputationAPI(t *testing.T) (*API, *relaystore.Store) {
	t.Helper()
	store := preparedAdminStore(t)
	api := New(store, "test-admin-token", "atmos.email")
	return api, store
}

func TestSenderReputation_RequiresAdminAuth(t *testing.T) {
	api, _ := newSenderReputationAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: status = %d, want 401", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong auth: status = %d, want 401", w.Code)
	}
}

func TestSenderReputation_RejectsBadMethod(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status = %d, want 405", w.Code)
	}
}

func TestSenderReputation_RejectsMissingDID(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/admin/sender-reputation", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing did: status = %d, want 400", w.Code)
	}
}

func TestSenderReputation_RejectsMalformedDID(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/admin/sender-reputation?did=not-a-did", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed did: status = %d, want 400", w.Code)
	}
}

func TestSenderReputation_RejectsBadSinceFormat(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	req := httptest.NewRequest(http.MethodGet,
		"/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx&since=last-tuesday", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad since: status = %d, want 400", w.Code)
	}
}

func TestSenderReputation_RejectsSinceBeyondMaxLookback(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	tooOld := time.Now().Add(-2 * 365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	url := "/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx&since=" + tooOld
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("since too old: status = %d, want 400", w.Code)
	}
}

func TestSenderReputation_HappyPath_EmptyStoreReturnsZeroes(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	req := httptest.NewRequest(http.MethodGet,
		"/admin/sender-reputation?did=did:plc:abcdefghijklmnopqrstuvwx", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var rep relaystore.SenderReputation
	if err := json.NewDecoder(w.Body).Decode(&rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.DID != "did:plc:abcdefghijklmnopqrstuvwx" {
		t.Errorf("DID = %q", rep.DID)
	}
	if rep.Total != 0 || rep.Bounces != 0 || rep.Complaints != 0 {
		t.Errorf("counts = (%d,%d,%d), want all zero", rep.Total, rep.Bounces, rep.Complaints)
	}
}

func TestSenderReputation_HappyPath_AggregatesEvents(t *testing.T) {
	api, store := newSenderReputationAPI(t)
	ctx := context.Background()
	did := "did:plc:abcdefghijklmnopqrstuvwx"
	now := time.Now().UTC()

	// 3 deliveries + 1 bounce in the default 30-day window
	for i, action := range []string{"delivery_result", "delivery_result", "delivery_result", "bounce_received"} {
		raw := ""
		if action == "bounce_received" {
			raw = `{"BounceType":"hard"}`
		}
		if err := store.InsertRelayEvent(ctx, &relaystore.RelayEvent{
			ActionID: int64(i + 1), KafkaOffset: int64(i + 1),
			IngestedAt: now, EventTimestamp: now.Add(-1 * time.Hour),
			ActionName: action, SenderDID: did, Raw: raw,
		}); err != nil {
			t.Fatalf("InsertRelayEvent %d: %v", i, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet,
		"/admin/sender-reputation?did="+did, nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var rep relaystore.SenderReputation
	if err := json.NewDecoder(w.Body).Decode(&rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.Total != 3 {
		t.Errorf("Total = %d, want 3", rep.Total)
	}
	if rep.Bounces != 1 {
		t.Errorf("Bounces = %d, want 1", rep.Bounces)
	}
}

func TestSenderReputation_CustomSinceParam(t *testing.T) {
	api, store := newSenderReputationAPI(t)
	ctx := context.Background()
	did := "did:plc:abcdefghijklmnopqrstuvwx"
	now := time.Now().UTC()

	// One event 10 days ago. With `since` set to 5 days ago, it should
	// not be counted.
	if err := store.InsertRelayEvent(ctx, &relaystore.RelayEvent{
		ActionID: 1, KafkaOffset: 1,
		IngestedAt: now, EventTimestamp: now.Add(-10 * 24 * time.Hour),
		ActionName: "delivery_result", SenderDID: did,
	}); err != nil {
		t.Fatalf("InsertRelayEvent: %v", err)
	}

	since := now.Add(-5 * 24 * time.Hour).Format(time.RFC3339)
	req := httptest.NewRequest(http.MethodGet,
		"/admin/sender-reputation?did="+did+"&since="+since, nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var rep relaystore.SenderReputation
	if err := json.NewDecoder(w.Body).Decode(&rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.Total != 0 {
		t.Errorf("Total = %d, want 0 (event was outside since=5d window)", rep.Total)
	}
}

// testAdminAPIWithPII mirrors testAdminAPI but configures a PIIKey so
// the migrate endpoint has a key to rotate to. The PIIKey value is
// deterministic for test reproducibility.
func testAdminAPIWithPII(t *testing.T) (*API, *relaystore.Store) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	store := preparedAdminStoreWithPIIKey(t, relaystore.PIIKey(key))
	return New(store, "test-admin-token", "atmos.email"), store
}

func TestMigrateDKIMEncryption_HTTPContract(t *testing.T) {
	api, store := testAdminAPIWithPII(t)
	// Enable migrations explicitly; their default response is 404.
	api.SetMigrationEndpointsEnabled(true)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed: one member-domain row via the normal path (already encrypted).
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: "did:plc:httpmig", Status: relaystore.StatusActive,
		HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain: "fresh.example", DID: "did:plc:httpmig",
		APIKeyHash:   []byte("h"),
		DKIMRSAPriv:  append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("rsa")...),
		DKIMEdPriv:   append([]byte{0x30, 0x2e, 0x02, 0x01}, []byte("ed")...),
		DKIMSelector: "sel",
		CreatedAt:    now,
	}); err != nil {
		t.Fatal(err)
	}

	// POST without auth → 401
	req := httptest.NewRequest(http.MethodPost, "/admin/migrate-dkim-encryption", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauth POST: status=%d, want 401", w.Code)
	}

	// GET → 405 even with auth (POST-only mutation endpoint)
	req = httptest.NewRequest(http.MethodGet, "/admin/migrate-dkim-encryption", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status=%d, want 405", w.Code)
	}

	// POST with auth → 200 + JSON body. Row was already encrypted by
	// InsertMemberDomain, so we expect Skipped=1, Rotated=0.
	req = httptest.NewRequest(http.MethodPost, "/admin/migrate-dkim-encryption", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("authed POST: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp relaystore.DKIMEncryptionRotateResult
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Rotated != 0 || resp.Skipped != 1 {
		t.Errorf("result: %+v, want {Rotated:0 Skipped:1}", resp)
	}
}

func TestMigrateDKIMEncryption_NoPIIKeyReturns500(t *testing.T) {
	api, _ := testAdminAPI(t) // no PIIKey
	api.SetMigrationEndpointsEnabled(true)
	req := httptest.NewRequest(http.MethodPost, "/admin/migrate-dkim-encryption", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("no-key endpoint should 500: got status=%d body=%q", w.Code, w.Body.String())
	}
}

// TestDualTokenRotation pins the zero-downtime admin-token rotation
// surface: when SetPrevAdminToken is called with a non-empty value,
// requireAuth MUST accept either the primary or the previous token.
// This is the contract operators rely on to deploy a new token while
// keeping the old one briefly valid for downstream consumer updates,
// then redeploy with the previous slot cleared. Wrong or empty bearers
// continue to 401.
func TestDualTokenRotation(t *testing.T) {
	api, _ := testAdminAPI(t) // primary token = "test-admin-token"
	api.SetPrevAdminToken("legacy-token-being-rotated-out")

	// Use /admin/stats — a trivially authed endpoint that returns 200 on
	// auth success regardless of store contents.
	for _, tc := range []struct {
		name       string
		bearer     string
		wantStatus int
	}{
		{"primary token accepted", "test-admin-token", http.StatusOK},
		{"previous token accepted", "legacy-token-being-rotated-out", http.StatusOK},
		{"unrelated token rejected", "definitely-not-a-token", http.StatusUnauthorized},
		{"empty bearer rejected", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/admin/stats", nil)
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Errorf("status=%d, want %d (body=%q)", w.Code, tc.wantStatus, w.Body.String())
			}
		})
	}

	// Clearing the previous slot returns the API to single-token mode —
	// the previously-valid legacy token is now rejected.
	api.SetPrevAdminToken("")
	req := httptest.NewRequest(http.MethodGet, "/admin/stats", nil)
	req.Header.Set("Authorization", "Bearer legacy-token-being-rotated-out")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("after SetPrevAdminToken(\"\"), legacy token should be rejected; got status=%d", w.Code)
	}
}

// Disabled migrations return 404 before method or credential checks.
func TestMigrateEndpoints_DefaultOffReturns404(t *testing.T) {
	api, _ := testAdminAPI(t)
	// NOT enabling — the whole point of this test.
	for _, path := range []string{
		"/admin/migrate-dkim-encryption",
		"/admin/migrate-forward-to-encryption",
	} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("default-off %s: status=%d, want 404 (gate should hide existence)", path, w.Code)
		}
	}
}

// DKIM passes from two distinct receivers make the domain eligible for warming.
func TestSendTestResultAutoFlipsEligibility(t *testing.T) {
	api, store := testAdminAPI(t)
	ctx := context.Background()
	now := time.Now().UTC()

	did := "did:plc:autoflip22222222222222222"
	domain := "autoflip.example"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: "active",
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain: domain, DID: did,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel1",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	// InsertMemberDomain set warmup_eligible=0 (phase 1 default for
	// new enrollments). Confirm.
	eligible, err := store.IsWarmupEligible(ctx, domain)
	if err != nil || eligible {
		t.Fatalf("initial eligibility: eligible=%v err=%v; want false", eligible, err)
	}

	// Record two send-test rows targeting two different receivers.
	if _, err := store.RecordSendTest(ctx, domain, "test+gmail@gmail.com", "<m1@a>", now); err != nil {
		t.Fatalf("RecordSendTest gmail: %v", err)
	}
	if _, err := store.RecordSendTest(ctx, domain, "test+proton@proton.me", "<m2@a>", now); err != nil {
		t.Fatalf("RecordSendTest proton: %v", err)
	}

	post := func(messageID, header string) int {
		body := fmt.Sprintf(`{"messageId":%q,"authResults":%q}`, messageID, header)
		req := httptest.NewRequest(http.MethodPost,
			"/admin/domain/"+domain+"/test-result", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-admin-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		return w.Code
	}

	// First receiver passes — threshold not yet met (count=1).
	if code := post("<m1@a>", "mx.google.com; dkim=pass; spf=pass; dmarc=pass"); code != http.StatusOK {
		t.Fatalf("post 1: status=%d", code)
	}
	eligible, err = store.IsWarmupEligible(ctx, domain)
	if err != nil || eligible {
		t.Errorf("after 1 pass: eligible=%v err=%v; want false (threshold not met)", eligible, err)
	}

	// Second distinct receiver passes — threshold met, auto-flip
	// should fire.
	if code := post("<m2@a>", "mail.protonmail.ch; dkim=pass; spf=pass; dmarc=pass"); code != http.StatusOK {
		t.Fatalf("post 2: status=%d", code)
	}
	eligible, err = store.IsWarmupEligible(ctx, domain)
	if err != nil {
		t.Fatalf("IsWarmupEligible: %v", err)
	}
	if !eligible {
		t.Errorf("expected auto-flip after 2 distinct receivers passed; got eligible=false")
	}
}

// TestSendTestResultNoFlipOnDKIMFail pins that a fail result is
// recorded but never triggers the auto-flip code path.
func TestSendTestResultNoFlipOnDKIMFail(t *testing.T) {
	api, store := testAdminAPI(t)
	ctx := context.Background()
	now := time.Now().UTC()

	did := "did:plc:nofail2222222222222222222"
	domain := "nofail.example"
	relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: "active",
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	})
	relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain: domain, DID: did,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "sel1",
		CreatedAt: now,
	})

	store.RecordSendTest(ctx, domain, "test+gmail@gmail.com", "<f1@a>", now)
	store.RecordSendTest(ctx, domain, "test+proton@proton.me", "<f2@a>", now)

	post := func(messageID, header string) int {
		body := fmt.Sprintf(`{"messageId":%q,"authResults":%q}`, messageID, header)
		req := httptest.NewRequest(http.MethodPost,
			"/admin/domain/"+domain+"/test-result", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-admin-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		return w.Code
	}

	// Two distinct receivers, both fail. Threshold should NOT fire
	// (we count only dkim=pass).
	post("<f1@a>", "mx.google.com; dkim=fail; spf=pass; dmarc=fail")
	post("<f2@a>", "mail.protonmail.ch; dkim=fail; spf=pass; dmarc=fail")

	eligible, err := store.IsWarmupEligible(ctx, domain)
	if err != nil {
		t.Fatalf("IsWarmupEligible: %v", err)
	}
	if eligible {
		t.Errorf("expected eligible=false after two dkim=fail receivers; got true")
	}
}

func TestDomainCapExceededMessageDoesNotLinkRetiredPricing(t *testing.T) {
	message := DomainCapExceededMessage("self-host")
	if strings.Contains(message, "/pricing") || !strings.Contains(message, "Contact the operator") {
		t.Fatalf("domain-cap guidance points at retired pricing: %s", message)
	}
}
