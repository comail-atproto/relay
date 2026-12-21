// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLabelCheckerVerified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false, "uri": r.URL.Query().Get("uriPatterns")},
				{"val": "relay-member", "neg": false, "uri": r.URL.Query().Get("uriPatterns")},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	ok, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("CheckLabels: %v", err)
	}
	if !ok {
		t.Error("CheckLabels = false, want true (both labels present)")
	}
}

func TestLabelCheckerWithoutURLDeniesAccessAndNeverContactsAdmin(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	checker := NewLabelChecker("", srv.Client())
	checker.SetAdminURL(srv.URL)
	checker.SetAdminToken("test-token")
	ctx := context.Background()
	did := "did:plc:test"
	if ok, err := checker.CheckLabels(ctx, did, 0); ok || err == nil {
		t.Errorf("CheckLabels = %v, %v; want unavailable", ok, err)
	}
	if labels, err := checker.QueryLabelsWithStatus(ctx, did); labels != nil || err == nil {
		t.Errorf("QueryLabelsWithStatus = %v, %v; want unavailable", labels, err)
	}
	if labels, err := checker.QueryLabels(ctx, did); labels != nil || err == nil {
		t.Errorf("QueryLabels = %v, %v; want unavailable", labels, err)
	}
	if states, err := checker.QueryVerificationState(ctx, did); states != nil || err == nil {
		t.Errorf("QueryVerificationState = %v, %v; want unavailable", states, err)
	}
	if checker.Reachable() {
		t.Error("disabled labeler reported reachable")
	}
	if err := checker.ForceReverify(ctx, did); err == nil {
		t.Error("disabled labeler accepted reverification")
	}
	if err := checker.RevokeMember(ctx, did, "test"); err == nil {
		t.Error("disabled labeler accepted revocation")
	}
	if err := checker.UnrevokeMember(ctx, did, "test"); err == nil {
		t.Error("disabled labeler accepted unrevocation")
	}
	_ = checker.ProbeAdminReachable(ctx)
	if got := requests.Load(); got != 0 {
		t.Errorf("disabled labeler made %d admin requests", got)
	}
}

func TestLabelCheckerMissingLabel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only return one label — should fail
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	ok, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("CheckLabels: %v", err)
	}
	if ok {
		t.Error("CheckLabels = true, want false (missing relay-member)")
	}
}

func TestLabelCheckerNegatedLabel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": true}, // negated
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	ok, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("CheckLabels: %v", err)
	}
	if ok {
		t.Error("CheckLabels = true, want false (relay-member is negated)")
	}
}

func TestLabelCheckerLatestNegationWins(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
				{"val": "relay-member", "neg": true},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	ok, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("CheckLabels: %v", err)
	}
	if ok {
		t.Error("CheckLabels = true, want false (latest relay-member record is negated)")
	}
}

func TestQueryLabelsWithStatusPaginates(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := r.URL.Query().Get("limit"); got != "250" {
			t.Errorf("limit = %q, want 250", got)
		}
		switch cursor := r.URL.Query().Get("cursor"); cursor {
		case "":
			labels := make([]map[string]any, 0, 250)
			for i := 0; i < 248; i++ {
				labels = append(labels, map[string]any{"val": fmt.Sprintf("history-%03d", i)})
			}
			labels = append(labels,
				map[string]any{"val": "verified-mail-operator", "neg": true},
				map[string]any{"val": "relay-member", "neg": true},
			)
			json.NewEncoder(w).Encode(map[string]any{"cursor": "250", "labels": labels})
		case "250":
			json.NewEncoder(w).Encode(map[string]any{
				"cursor": "252",
				"labels": []map[string]any{
					{"val": "verified-mail-operator", "neg": false},
					{"val": "relay-member", "neg": false},
				},
			})
		default:
			t.Fatalf("unexpected cursor %q", cursor)
		}
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	labels, err := checker.QueryLabelsWithStatus(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("QueryLabelsWithStatus: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("labeler calls = %d, want 2", got)
	}

	effective := make(map[string]bool, len(labels))
	for _, label := range labels {
		effective[label.Val] = !label.Neg
	}
	if !effective["verified-mail-operator"] || !effective["relay-member"] {
		t.Errorf("effective labels = %v, want both required labels active", effective)
	}
}

func TestQueryLabelsWithStatusRejectsNonAdvancingCursor(t *testing.T) {
	labels := make([]map[string]any, 250)
	for i := range labels {
		labels[i] = map[string]any{"val": fmt.Sprintf("history-%03d", i)}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"cursor": "stuck", "labels": labels})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	if _, err := checker.QueryLabelsWithStatus(context.Background(), "did:plc:test"); err == nil {
		t.Fatal("QueryLabelsWithStatus error = nil, want non-advancing cursor error")
	}
}

func TestLabelCheckerFailClosed(t *testing.T) {
	// Server that always returns 500
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	_, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err == nil {
		t.Error("CheckLabels should return error when labeler is unreachable (fail-closed)")
	}
}

func TestLabelCheckerFailClosedUnreachable(t *testing.T) {
	// Unreachable URL
	checker := NewLabelChecker("http://127.0.0.1:1", &http.Client{Timeout: 100 * time.Millisecond})

	_, err := checker.CheckLabels(context.Background(), "did:plc:test", 0)
	if err == nil {
		t.Error("CheckLabels should return error when labeler is unreachable (fail-closed)")
	}
}

func TestLabelCheckerGraduatedCacheTTL(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	// First call — should hit the server
	ok, cached, err := checker.CheckLabelsWithCache(context.Background(), "did:plc:cached", 0)
	if err != nil || !ok || cached {
		t.Fatalf("first call: ok=%v, cached=%v, err=%v", ok, cached, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 server call, got %d", calls.Load())
	}

	// Second call immediately — should use cache (new member, 5min TTL)
	ok, cached, err = checker.CheckLabelsWithCache(context.Background(), "did:plc:cached", 0)
	if err != nil || !ok || !cached {
		t.Fatalf("cached call: ok=%v, cached=%v, err=%v", ok, cached, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 server call (cached), got %d", calls.Load())
	}

	// Established member (100+ sends) — same cache behavior on immediate re-check
	ok, err = checker.CheckLabels(context.Background(), "did:plc:cached", 200)
	if err != nil || !ok {
		t.Fatalf("established call: ok=%v, err=%v", ok, err)
	}
	// Still cached from first call
	if calls.Load() != 1 {
		t.Fatalf("expected 1 server call (established cached), got %d", calls.Load())
	}
}

func TestLabelCheckerCacheExpiry(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{
			"labels": []map[string]any{
				{"val": "verified-mail-operator", "neg": false},
				{"val": "relay-member", "neg": false},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})

	// Override TTL for testing
	checker.newMemberTTL = 50 * time.Millisecond

	ok, _ := checker.CheckLabels(context.Background(), "did:plc:expiry", 0)
	if !ok {
		t.Fatal("first call should succeed")
	}

	// Wait for cache to expire
	time.Sleep(60 * time.Millisecond)

	ok, _ = checker.CheckLabels(context.Background(), "did:plc:expiry", 0)
	if !ok {
		t.Fatal("expired-cache call should re-fetch and succeed")
	}
	if calls.Load() != 2 {
		t.Errorf("expected 2 server calls after cache expiry, got %d", calls.Load())
	}
}

func TestLabelCheckerAdminURLRouting(t *testing.T) {
	var dataCalls, adminCalls atomic.Int32

	dataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataCalls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"labels": []any{}})
	}))
	defer dataSrv.Close()

	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer adminSrv.Close()

	checker := NewLabelChecker(dataSrv.URL, &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminURL(adminSrv.URL)
	checker.SetAdminToken("test-token")

	if err := checker.RevokeMember(context.Background(), "did:plc:test", "test"); err != nil {
		t.Fatalf("RevokeMember: %v", err)
	}
	if err := checker.ForceReverify(context.Background(), "did:plc:test"); err != nil {
		t.Fatalf("ForceReverify: %v", err)
	}
	if err := checker.UnrevokeMember(context.Background(), "did:plc:test", "reenroll"); err != nil {
		t.Fatalf("UnrevokeMember: %v", err)
	}
	_, _ = checker.CheckLabels(context.Background(), "did:plc:test", 0)

	if got := adminCalls.Load(); got != 3 {
		t.Errorf("admin server calls = %d, want 3 (revoke + reverify + unrevoke)", got)
	}
	if got := dataCalls.Load(); got != 1 {
		t.Errorf("data server calls = %d, want 1 (CheckLabels)", got)
	}
}

func TestLabelCheckerAdminURLFallback(t *testing.T) {
	var adminCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/revoke" {
			adminCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"labels": []any{}})
	}))
	defer srv.Close()

	// No SetAdminURL call — admin should fall back to labelerURL.
	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminToken("test-token")

	if err := checker.RevokeMember(context.Background(), "did:plc:test", "test"); err != nil {
		t.Fatalf("RevokeMember: %v", err)
	}
	if got := adminCalls.Load(); got != 1 {
		t.Errorf("admin calls = %d, want 1 (fallback to labelerURL)", got)
	}
}

// TestUnrevokeMember_URLAndAuth verifies that UnrevokeMember POSTs to
// /admin/unrevoke with the correct query params and bearer token.
func TestUnrevokeMember_URLAndAuth(t *testing.T) {
	var gotMethod, gotPath, gotAuth, gotDID, gotReason string
	var called atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotDID = r.URL.Query().Get("did")
		gotReason = r.URL.Query().Get("reason")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminToken("secret-token")

	if err := checker.UnrevokeMember(context.Background(), "did:plc:unrevtest1234567890", "reenroll"); err != nil {
		t.Fatalf("UnrevokeMember: %v", err)
	}
	if got := called.Load(); got != 1 {
		t.Fatalf("labeler calls: want 1, got %d", got)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method: want POST, got %s", gotMethod)
	}
	if gotPath != "/admin/unrevoke" {
		t.Errorf("path: want /admin/unrevoke, got %s", gotPath)
	}
	if gotAuth != "Bearer secret-token" {
		t.Errorf("auth: want Bearer secret-token, got %q", gotAuth)
	}
	if gotDID != "did:plc:unrevtest1234567890" {
		t.Errorf("did: got %q", gotDID)
	}
	if gotReason != "reenroll" {
		t.Errorf("reason: got %q", gotReason)
	}
}

// TestUnrevokeMember_NoTokenErrors: without an admin token configured,
// UnrevokeMember must error rather than issue an unauthenticated request.
func TestUnrevokeMember_NoTokenErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("should not have called the server when no admin token is configured")
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	// No SetAdminToken.
	if err := checker.UnrevokeMember(context.Background(), "did:plc:test", "r"); err == nil {
		t.Fatal("UnrevokeMember with no token: want error, got nil")
	}
}

// TestUnrevokeMember_Non200Errors: a non-200 response must surface as an error.
func TestUnrevokeMember_Non200Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminToken("test-token")

	if err := checker.UnrevokeMember(context.Background(), "did:plc:test", "r"); err == nil {
		t.Fatal("UnrevokeMember on 500: want error, got nil")
	}
}

func TestProbeAdminReachable_404Fails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	checker := NewLabelChecker("http://data.invalid", &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminURL(srv.URL)
	checker.SetAdminToken("test-token")

	err := checker.ProbeAdminReachable(context.Background())
	if err == nil {
		t.Fatal("ProbeAdminReachable returned nil; want error for 404 (misconfig signal)")
	}
}

func TestProbeAdminReachable_405Passes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()

	checker := NewLabelChecker("http://data.invalid", &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminURL(srv.URL)
	checker.SetAdminToken("test-token")

	if err := checker.ProbeAdminReachable(context.Background()); err != nil {
		t.Errorf("ProbeAdminReachable on 405 returned error: %v (405 = labeler answered, that's fine)", err)
	}
}

func TestProbeAdminReachable_401Passes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	checker := NewLabelChecker("http://data.invalid", &http.Client{Timeout: 5 * time.Second})
	checker.SetAdminURL(srv.URL)
	checker.SetAdminToken("test-token")

	if err := checker.ProbeAdminReachable(context.Background()); err != nil {
		t.Errorf("ProbeAdminReachable on 401 returned error: %v (auth challenge = labeler answered)", err)
	}
}

func TestProbeAdminReachable_NoTokenSkips(t *testing.T) {
	// Server would 404 if called, but probe should no-op without token.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("probe should not have called the server when no admin token is configured")
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	// No SetAdminToken — no admin RPCs would ever fire, so the probe is a no-op.

	if err := checker.ProbeAdminReachable(context.Background()); err != nil {
		t.Errorf("ProbeAdminReachable with no admin token returned error: %v", err)
	}
}

func TestProbeAdminReachable_TransportErrorIsNotConfigBug(t *testing.T) {
	// Point at a dead address — transport failure should be tolerated
	// (labeler is just unreachable, not misconfigured).
	checker := NewLabelChecker("http://data.invalid", &http.Client{Timeout: 100 * time.Millisecond})
	checker.SetAdminURL("http://127.0.0.1:1") // port 1 = nobody listening
	checker.SetAdminToken("test-token")

	if err := checker.ProbeAdminReachable(context.Background()); err != nil {
		t.Errorf("ProbeAdminReachable returned error for transport failure: %v (should warn-only)", err)
	}
}

// QueryVerificationState parses the labeler's per-domain
// reconciliation lifecycle and keys it by domain.
func TestQueryVerificationState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Path; got != "/xrpc/email.atmos.getVerificationStatus" {
			t.Errorf("path = %q", got)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"did": r.URL.Query().Get("did"),
			"attestations": []map[string]any{
				{
					"domain":       "ok.example",
					"verified":     true,
					"status":       "verified",
					"attemptCount": 0,
				},
				{
					"domain":       "stuck.example",
					"verified":     false,
					"status":       "failed",
					"failureKind":  "transient",
					"reason":       "DKIM: no record for selector atmos20260527r",
					"attemptCount": 4,
					"nextCheckAt":  "2026-05-27T13:00:00Z",
				},
			},
		})
	}))
	defer srv.Close()

	checker := NewLabelChecker(srv.URL, &http.Client{Timeout: 5 * time.Second})
	states, err := checker.QueryVerificationState(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("QueryVerificationState: %v", err)
	}
	if len(states) != 2 {
		t.Fatalf("got %d states, want 2", len(states))
	}
	if states["ok.example"].Status != "verified" {
		t.Errorf("ok.example status = %q, want verified", states["ok.example"].Status)
	}
	stuck := states["stuck.example"]
	if stuck.Status != "failed" || stuck.FailureKind != "transient" {
		t.Errorf("stuck status/kind = %q/%q", stuck.Status, stuck.FailureKind)
	}
	if stuck.Reason != "DKIM: no record for selector atmos20260527r" {
		t.Errorf("stuck reason = %q", stuck.Reason)
	}
	if stuck.AttemptCount != 4 {
		t.Errorf("stuck attemptCount = %d, want 4", stuck.AttemptCount)
	}
	if stuck.NextCheckAt != "2026-05-27T13:00:00Z" {
		t.Errorf("stuck nextCheckAt = %q", stuck.NextCheckAt)
	}
}

// An unreachable labeler degrades to (nil, nil) so the account page falls
// back to the live-DNS verdict rather than erroring.
func TestQueryVerificationStateUnreachable(t *testing.T) {
	checker := NewLabelChecker("http://127.0.0.1:1", &http.Client{Timeout: 100 * time.Millisecond})
	states, err := checker.QueryVerificationState(context.Background(), "did:plc:test")
	if err != nil {
		t.Errorf("err = %v, want nil (best-effort)", err)
	}
	if states != nil {
		t.Errorf("states = %v, want nil", states)
	}
}
