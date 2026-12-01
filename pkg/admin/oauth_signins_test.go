// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestOAuthSigninsHappyPath(t *testing.T) {
	api, store := testAdminAPI(t)
	ctx := context.Background()

	// Seed three signins across two DIDs and two flows.
	t1 := time.Date(2026, 4, 18, 7, 47, 0, 0, time.UTC)
	t2 := time.Date(2026, 4, 20, 19, 8, 0, 0, time.UTC)
	t3 := time.Date(2026, 4, 21, 0, 40, 0, 0, time.UTC)
	for _, s := range []*relaystore.OAuthSignin{
		{DID: "did:plc:scott", Handle: "example.com", PDS: "https://pds.example.com", Domain: "example.com", Flow: relaystore.OAuthFlowAttestation, CreatedAt: t1},
		{DID: "did:plc:scott", Handle: "example.com", PDS: "https://pds.example.com", Domain: "example.com", Flow: relaystore.OAuthFlowRecovery, CreatedAt: t2},
		{DID: "did:plc:other", Handle: "other.example", PDS: "https://example.host.bsky.network", Domain: "other.example", Flow: relaystore.OAuthFlowAttestation, CreatedAt: t3},
	} {
		if err := relaystoretest.RecordOAuthSignin(ctx, store, s); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/oauth-signins", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type=%q want application/json", got)
	}

	var resp struct {
		Signins []OAuthSigninResponse `json:"signins"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Signins) != 3 {
		t.Fatalf("got %d signins, want 3", len(resp.Signins))
	}
	// Newest first.
	if resp.Signins[0].DID != "did:plc:other" {
		t.Errorf("first row DID=%q, want did:plc:other", resp.Signins[0].DID)
	}
	if resp.Signins[0].CreatedAt != t3.Format(time.RFC3339) {
		t.Errorf("CreatedAt=%q, want %s", resp.Signins[0].CreatedAt, t3.Format(time.RFC3339))
	}
	if resp.Signins[0].Flow != relaystore.OAuthFlowAttestation {
		t.Errorf("Flow=%q, want %q", resp.Signins[0].Flow, relaystore.OAuthFlowAttestation)
	}
}

func TestOAuthSigninsUnauthorized(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/oauth-signins", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("got status %d, want 401", w.Code)
	}
}

func TestOAuthSigninsMethodNotAllowed(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest(http.MethodPost, "/admin/oauth-signins", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("got status %d, want 405", w.Code)
	}
}

func TestOAuthSigninsSinceFilter(t *testing.T) {
	api, store := testAdminAPI(t)
	ctx := context.Background()

	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, ts := range []time.Time{old, recent} {
		if err := relaystoretest.RecordOAuthSignin(ctx, store, &relaystore.OAuthSignin{
			DID:       "did:plc:user",
			Flow:      relaystore.OAuthFlowAttestation,
			CreatedAt: ts,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	cutoff := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	req := httptest.NewRequest(http.MethodGet,
		"/admin/oauth-signins?since="+cutoff.Format(time.RFC3339), nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Signins []OAuthSigninResponse `json:"signins"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Signins) != 1 {
		t.Fatalf("got %d signins, want 1 (only recent should pass)", len(resp.Signins))
	}
	if resp.Signins[0].CreatedAt != recent.Format(time.RFC3339) {
		t.Errorf("got %q, want %q", resp.Signins[0].CreatedAt, recent.Format(time.RFC3339))
	}
}

func TestOAuthSigninsBadSince(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/oauth-signins?since=notatime", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("got status %d, want 400", w.Code)
	}
}

func TestOAuthSigninsBadLimit(t *testing.T) {
	api, _ := testAdminAPI(t)

	for _, raw := range []string{"-1", "abc"} {
		req := httptest.NewRequest(http.MethodGet, "/admin/oauth-signins?limit="+raw, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("limit=%q: got status %d, want 400", raw, w.Code)
		}
	}
}

func TestOAuthSigninsEmpty(t *testing.T) {
	api, _ := testAdminAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/oauth-signins", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	var resp struct {
		Signins []OAuthSigninResponse `json:"signins"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Signins == nil {
		t.Error("signins should be empty array, not null")
	}
	if len(resp.Signins) != 0 {
		t.Errorf("got %d signins, want 0", len(resp.Signins))
	}
}
