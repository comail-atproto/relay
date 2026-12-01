// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLabelCheckerCleanExpired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	checker.newMemberTTL = 50 * time.Millisecond
	checker.establishedMemberTTL = 50 * time.Millisecond

	// Populate cache with 3 entries
	for _, did := range []string{"did:plc:a", "did:plc:b", "did:plc:c"} {
		checker.CheckLabels(context.Background(), did, 0)
	}

	checker.mu.RLock()
	if len(checker.cache) != 3 {
		t.Fatalf("cache size = %d, want 3", len(checker.cache))
	}
	checker.mu.RUnlock()

	// Wait for entries to expire
	time.Sleep(60 * time.Millisecond)

	// Clean should remove all expired entries
	removed := checker.CleanExpired()
	if removed != 3 {
		t.Errorf("CleanExpired removed %d, want 3", removed)
	}

	checker.mu.RLock()
	if len(checker.cache) != 0 {
		t.Errorf("cache size after clean = %d, want 0", len(checker.cache))
	}
	checker.mu.RUnlock()
}

func TestLabelCheckerCleanExpiredKeepsFresh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	// Long TTL — entries won't expire
	checker.newMemberTTL = 1 * time.Hour

	checker.CheckLabels(context.Background(), "did:plc:fresh", 0)

	removed := checker.CleanExpired()
	if removed != 0 {
		t.Errorf("CleanExpired removed %d, want 0 (entry is fresh)", removed)
	}

	checker.mu.RLock()
	if len(checker.cache) != 1 {
		t.Errorf("cache size = %d, want 1", len(checker.cache))
	}
	checker.mu.RUnlock()
}
