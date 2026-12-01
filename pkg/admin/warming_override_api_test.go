// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func seedOverrideMember(t *testing.T, store *relaystore.Store, did string) {
	t.Helper()
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID:         did,
		Status:      "active",
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
}

func warmingOverrideRequest(t *testing.T, api *API, method, did string, body map[string]string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "/admin/members/"+did+"/warming-override", rdr)
	if auth {
		req.Header.Set("Authorization", "Bearer test-admin-token")
	}
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	return w
}

func TestWarmingOverrideSetPersistsAndAudits(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:overrideapiaaaaaaaaaaaaa"
	seedOverrideMember(t, store, did)

	w := warmingOverrideRequest(t, api, http.MethodPost, did,
		map[string]string{"tier": "warmed", "reason": "verified bulk sender"}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	m, err := store.GetMember(context.Background(), did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.WarmingOverride != "warmed" {
		t.Errorf("WarmingOverride = %q, want \"warmed\"", m.WarmingOverride)
	}

	notes, err := store.ListMemberReviewNotes(context.Background(), did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("len(notes) = %d, want 1", len(notes))
	}
	if notes[0].Action != relaystore.ReviewActionWarmingOverrideSet {
		t.Errorf("Action = %q, want %q", notes[0].Action, relaystore.ReviewActionWarmingOverrideSet)
	}
	if notes[0].Actor != "machine" {
		t.Errorf("Actor = %q, want \"machine\" (bearer-token caller, not client-supplied)", notes[0].Actor)
	}
	if !strings.Contains(notes[0].Note, "warmed") || !strings.Contains(notes[0].Note, "verified bulk sender") {
		t.Errorf("Note = %q, want tier + reason recorded", notes[0].Note)
	}
}

func TestWarmingOverrideClearPersistsAndAudits(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:overrideapibbbbbbbbbbbbb"
	seedOverrideMember(t, store, did)

	if w := warmingOverrideRequest(t, api, http.MethodPost, did,
		map[string]string{"tier": "warming", "reason": "burst incident"}, true); w.Code != http.StatusOK {
		t.Fatalf("set: status = %d, body: %s", w.Code, w.Body.String())
	}

	w := warmingOverrideRequest(t, api, http.MethodDelete, did,
		map[string]string{"reason": "incident resolved"}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("clear: status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	m, err := store.GetMember(context.Background(), did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.WarmingOverride != "" {
		t.Errorf("WarmingOverride = %q after clear, want \"\"", m.WarmingOverride)
	}

	notes, err := store.ListMemberReviewNotes(context.Background(), did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 2 {
		t.Fatalf("len(notes) = %d, want 2 (set + clear)", len(notes))
	}
	// Newest first.
	if notes[0].Action != relaystore.ReviewActionWarmingOverrideCleared {
		t.Errorf("Action = %q, want %q", notes[0].Action, relaystore.ReviewActionWarmingOverrideCleared)
	}
	if !strings.Contains(notes[0].Note, "incident resolved") {
		t.Errorf("Note = %q, want reason recorded", notes[0].Note)
	}
}

func TestWarmingOverrideClearIdempotentWithoutOverride(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:overrideapiccccccccccccc"
	seedOverrideMember(t, store, did)

	w := warmingOverrideRequest(t, api, http.MethodDelete, did,
		map[string]string{"reason": "just making sure"}, true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (idempotent clear); body: %s", w.Code, w.Body.String())
	}

	notes, err := store.ListMemberReviewNotes(context.Background(), did)
	if err != nil {
		t.Fatalf("ListMemberReviewNotes: %v", err)
	}
	if len(notes) != 0 {
		t.Errorf("len(notes) = %d, want 0 (no-op clear must not write audit rows)", len(notes))
	}
}

func TestWarmingOverrideValidation(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:overrideapiddddddddddddd"
	seedOverrideMember(t, store, did)

	tests := []struct {
		name   string
		method string
		body   map[string]string
		want   int
	}{
		{"invalid tier", http.MethodPost, map[string]string{"tier": "turbo", "reason": "r"}, http.StatusBadRequest},
		{"missing tier", http.MethodPost, map[string]string{"reason": "r"}, http.StatusBadRequest},
		{"missing reason", http.MethodPost, map[string]string{"tier": "warmed"}, http.StatusBadRequest},
		{"no body", http.MethodPost, nil, http.StatusBadRequest},
		{"delete missing reason", http.MethodDelete, map[string]string{}, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := warmingOverrideRequest(t, api, tt.method, did, tt.body, true)
			if w.Code != tt.want {
				t.Errorf("status = %d, want %d; body: %s", w.Code, tt.want, w.Body.String())
			}
		})
	}

	m, err := store.GetMember(context.Background(), did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m.WarmingOverride != "" {
		t.Errorf("WarmingOverride = %q after rejected requests, want \"\"", m.WarmingOverride)
	}
	if notes, _ := store.ListMemberReviewNotes(context.Background(), did); len(notes) != 0 {
		t.Errorf("len(notes) = %d, want 0 (rejected requests must not audit)", len(notes))
	}
}

func TestWarmingOverrideAuthAndNotFound(t *testing.T) {
	api, _ := testAdminAPI(t)

	t.Run("unauthenticated", func(t *testing.T) {
		w := warmingOverrideRequest(t, api, http.MethodPost, "did:plc:overrideapieeeeeeeeeeeee",
			map[string]string{"tier": "warmed", "reason": "r"}, false)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
	})

	t.Run("unknown member", func(t *testing.T) {
		w := warmingOverrideRequest(t, api, http.MethodPost, "did:plc:overrideapifffffffffffff",
			map[string]string{"tier": "warmed", "reason": "r"}, true)
		if w.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404; body: %s", w.Code, w.Body.String())
		}
	})

	t.Run("invalid DID", func(t *testing.T) {
		w := warmingOverrideRequest(t, api, http.MethodPost, "not-a-did",
			map[string]string{"tier": "warmed", "reason": "r"}, true)
		if w.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400; body: %s", w.Code, w.Body.String())
		}
	})
}

func TestWarmingOverrideVisibleInMemberViews(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:overrideapiggggggggggggg"
	seedOverrideMember(t, store, did)

	if w := warmingOverrideRequest(t, api, http.MethodPost, did,
		map[string]string{"tier": "ramping", "reason": "manual ramp"}, true); w.Code != http.StatusOK {
		t.Fatalf("set: status = %d, body: %s", w.Code, w.Body.String())
	}

	t.Run("member status", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin/member/"+did, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body: %s", w.Code, w.Body.String())
		}
		var resp MemberStatusResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if resp.WarmingOverride != "ramping" {
			t.Errorf("WarmingOverride = %q, want \"ramping\"", resp.WarmingOverride)
		}
	})

	t.Run("members list", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/admin/members", nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body: %s", w.Code, w.Body.String())
		}
		var resp struct {
			Members []MemberStatusResponse `json:"members"`
		}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range resp.Members {
			if m.DID == did {
				found = true
				if m.WarmingOverride != "ramping" {
					t.Errorf("WarmingOverride = %q, want \"ramping\"", m.WarmingOverride)
				}
			}
		}
		if !found {
			t.Fatalf("member %s missing from list", did)
		}
	})
}
