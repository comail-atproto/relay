// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

// sentinelMutTestServer wires the same /admin/sentinel/* routes that
// admin.go does, against an in-memory store, so handler tests cover
// the actual routing + middleware composition (not just the bare
// handler in isolation). Returns the server + a helper that drives a
// POST with a freshly-fetched CSRF token.
func sentinelMutTestServer(t *testing.T) (*httptest.Server, *relaystore.Store, *sentinel.Engine) {
	t.Helper()
	s := newTestStore(t)
	engine := sentinel.New(s, sentinel.Config{Enabled: true}, nil)
	mux := http.NewServeMux()
	mux.Handle("/admin/sentinel/csrf-token", sentinelCSRFTokenHandler())
	mux.Handle("/admin/sentinel/alerts", sentinelAlertsAdminHandler(s))
	ack := requireSentinelCSRF(sentinelAlertAckHandler(s))
	mux.Handle("/admin/sentinel/alerts/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = admincontrol.WithOperatorIdentity(r, admincontrol.OperatorIdentity{DID: "scott", Role: "admin", Source: admincontrol.IdentitySourceAtproto})
		ack.ServeHTTP(w, r)
	}))
	// The production mux supplies the signed identity-aware gate. Mirror that
	// context here while allowing individual tests to exercise viewer/operator
	// denial with X-Test-Role.
	didMutations := requireSentinelCSRF(sentinelDIDMutationRouter(s, engine, sentinelAdminHandler(s, engine)))
	mux.Handle("/admin/sentinel/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Test-Role")
		if role == "" {
			role = "admin"
		}
		did := r.Header.Get("X-Test-DID")
		if did == "" {
			did = "scott"
		}
		r = admincontrol.WithOperatorIdentity(r, admincontrol.OperatorIdentity{DID: did, Role: role, Source: admincontrol.IdentitySourceAtproto})
		didMutations.ServeHTTP(w, r)
	}))
	mux.Handle("/admin/sentinel", sentinelAdminHandler(s, engine))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, s, engine
}

// fetchCSRFToken hits the issuance endpoint and returns the token +
// the cookie jar with the sentinel_csrf cookie set, ready to feed
// into subsequent POSTs.
func fetchCSRFToken(t *testing.T, srv *httptest.Server) (string, *http.Cookie) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/admin/sentinel/csrf-token")
	if err != nil {
		t.Fatalf("GET csrf-token: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csrf-token status = %d, want 200", resp.StatusCode)
	}
	var body sentinelCSRFTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode csrf-token: %v", err)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sentinelCSRFCookieName {
			return body.Token, c
		}
	}
	t.Fatalf("csrf-token response did not set sentinel_csrf cookie")
	return "", nil
}

func doSentinelPOST(t *testing.T, srv *httptest.Server, path string, body any, withCSRF bool) *http.Response {
	return doSentinelPOSTWithRole(t, srv, path, body, withCSRF, "")
}

func doSentinelPOSTWithRole(t *testing.T, srv *httptest.Server, path string, body any, withCSRF bool, role string) *http.Response {
	t.Helper()
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		req.Header.Set("X-Test-Role", role)
	}
	if withCSRF {
		tok, cookie := fetchCSRFToken(t, srv)
		req.AddCookie(cookie)
		req.Header.Set(sentinelCSRFHeaderName, tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func TestSentinelCSRFTokenIssuance(t *testing.T) {
	srv, _, _ := sentinelMutTestServer(t)
	tok, cookie := fetchCSRFToken(t, srv)
	if tok == "" {
		t.Fatal("empty token")
	}
	if cookie.Value != tok {
		t.Errorf("cookie value mismatch: cookie=%q token=%q", cookie.Value, tok)
	}
	if !cookie.HttpOnly {
		t.Error("csrf cookie not HttpOnly")
	}
	if cookie.Path != "/" {
		t.Errorf("csrf cookie Path = %q, want /", cookie.Path)
	}
}

func TestSentinelOverrideHappyPath(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:override-aaaaaaaa"
	insertSentinelTestMember(t, store, did, "override.example")

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/override", map[string]any{
		"type":          "threshold_mult",
		"thresholdMult": 1.5,
		"reason":        "vendor pre-warm",
		"createdBy":     "attacker",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	var body sentinelOverrideResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.ID <= 0 || body.DID != did || body.Type != "threshold_mult" {
		t.Errorf("unexpected response body: %+v", body)
	}
	if body.CreatedBy != "scott" {
		t.Fatalf("CreatedBy = %q, want signed actor scott", body.CreatedBy)
	}

	rows, err := store.GetActiveSentinelOverrides(context.Background(), did, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("GetActiveSentinelOverrides: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("active overrides = %d, want 1", len(rows))
	}
	if rows[0].ThresholdMult != 1.5 {
		t.Errorf("ThresholdMult = %v, want 1.5", rows[0].ThresholdMult)
	}
}

func TestSentinelOverrideMissingCSRF(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:nocsrf-aaaaaaaa"
	insertSentinelTestMember(t, store, did, "nocsrf.example")

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/override", map[string]any{
		"type": "allowlist", "reason": "x", "createdBy": "scott",
	}, false)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestSentinelOverrideMismatchedCSRF(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:mismatch-aaaaaa"
	insertSentinelTestMember(t, store, did, "mismatch.example")

	buf, _ := json.Marshal(map[string]any{
		"type": "allowlist", "reason": "x", "createdBy": "scott",
	})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/sentinel/"+did+"/override", bytes.NewReader(buf))
	req.AddCookie(&http.Cookie{Name: sentinelCSRFCookieName, Value: "cookie-tok"})
	req.Header.Set(sentinelCSRFHeaderName, "header-tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestSentinelOverrideValidation(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:val-aaaaaaaaaa"
	insertSentinelTestMember(t, store, did, "val.example")

	cases := []struct {
		name string
		body map[string]any
	}{
		{"bad type", map[string]any{"type": "nope", "reason": "r", "createdBy": "x"}},
		{"threshold_mult zero", map[string]any{"type": "threshold_mult", "thresholdMult": 0.0, "reason": "r", "createdBy": "x"}},
		{"empty reason", map[string]any{"type": "allowlist", "reason": "  ", "createdBy": "x"}},
		{"bad expires", map[string]any{"type": "allowlist", "reason": "r", "createdBy": "x", "expiresAt": "not-a-time"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/override", tc.body, true)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", resp.StatusCode)
			}
		})
	}
}

func TestSentinelOverrideSupersedesPriorViaHandler(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:super-aaaaaaaa"
	insertSentinelTestMember(t, store, did, "super.example")

	r1 := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/override", map[string]any{
		"type": "threshold_mult", "thresholdMult": 2.0, "reason": "first", "createdBy": "scott",
	}, true)
	r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("first POST status = %d", r1.StatusCode)
	}
	r2 := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/override", map[string]any{
		"type": "allowlist", "reason": "second", "createdBy": "scott",
	}, true)
	r2.Body.Close()
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("second POST status = %d", r2.StatusCode)
	}
	active, err := store.GetActiveSentinelOverrides(context.Background(), did, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("GetActiveSentinelOverrides: %v", err)
	}
	if len(active) != 1 || active[0].OverrideType != "allowlist" {
		t.Errorf("active = %+v, want exactly one allowlist row", active)
	}
}

func TestSentinelEscalateHappyPath(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:esc-aaaaaaaaaa"
	insertSentinelTestMember(t, store, did, "esc.example")

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/escalate", map[string]any{
		"tier": "orange", "reason": "manual review pending", "actedBy": "attacker",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body sentinelEscalateResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.NewTier != "orange" || body.PriorTier == "" {
		t.Errorf("body = %+v, want NewTier=orange + non-empty PriorTier", body)
	}
	if body.AlertID <= 0 {
		t.Errorf("AlertID = %d, want > 0", body.AlertID)
	}
	if body.ActedBy != "scott" {
		t.Fatalf("ActedBy = %q, want signed actor scott", body.ActedBy)
	}

	// Profile should be at orange now.
	p, err := store.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.Tier != "orange" {
		t.Errorf("profile.Tier = %q, want orange", p.Tier)
	}

	// Alert with rule_name=manual:escalate should be queryable.
	alerts, err := store.ListSentinelAlerts(context.Background(), relaystore.SentinelAlertFilter{
		MemberDID: did, RuleName: "manual:escalate",
	})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d, want 1; %+v", len(alerts), alerts)
	}
	if alerts[0].AlertTier != "orange" || !strings.Contains(alerts[0].ActionTaken, "scott") {
		t.Errorf("alert = %+v, want orange + actor=scott", alerts[0])
	}
}

func TestSentinelEscalateAutoSeedsProfile(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:noseed-aaaaaaaa"
	insertSentinelTestMember(t, store, did, "noseed.example")

	resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/escalate", map[string]any{
		"tier": "yellow", "reason": "preemptive", "actedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	p, err := store.GetSentinelProfile(context.Background(), did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.Tier != "yellow" {
		t.Errorf("profile.Tier = %q, want yellow (escalate should auto-seed)", p.Tier)
	}
}

func TestSentinelEscalateValidation(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:escv-aaaaaaaaa"
	insertSentinelTestMember(t, store, did, "escv.example")

	cases := []struct {
		name string
		body map[string]any
	}{
		{"bad tier", map[string]any{"tier": "purple", "reason": "x", "actedBy": "scott"}},
		{"empty reason", map[string]any{"tier": "red", "reason": "  ", "actedBy": "scott"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doSentinelPOST(t, srv, "/admin/sentinel/"+did+"/escalate", tc.body, true)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", resp.StatusCode)
			}
		})
	}
}

func TestSentinelDIDMutationsRejectViewerAndOperator(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:role-denied-aaaa"
	insertSentinelTestMember(t, store, did, "role-denied.example")
	for _, role := range []string{"viewer", "operator"} {
		t.Run(role, func(t *testing.T) {
			resp := doSentinelPOSTWithRole(t, srv, "/admin/sentinel/"+did+"/override", map[string]any{
				"type": "allowlist", "reason": "should be denied", "createdBy": "attacker",
			}, true, role)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("role %s status = %d, want 403", role, resp.StatusCode)
			}
		})
	}
}

func TestSentinelAckHappyPathAndIdempotent(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:ackh-aaaaaaaaa"
	insertSentinelTestMember(t, store, did, "ackh.example")
	alertID := seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "bounce_surge", Summary: "test",
	})

	// First ack — created=true, identity recorded.
	resp := doSentinelPOST(t, srv, "/admin/sentinel/alerts/"+strconv.FormatInt(alertID, 10)+"/ack", map[string]any{
		"ackedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body sentinelAlertAckResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !body.Created || body.AcknowledgedBy != "scott" {
		t.Errorf("first ack body = %+v, want Created=true AcknowledgedBy=scott", body)
	}
	firstAt := body.AcknowledgedAt

	// Second ack — created=false, identity + timestamp preserved.
	resp2 := doSentinelPOST(t, srv, "/admin/sentinel/alerts/"+strconv.FormatInt(alertID, 10)+"/ack", map[string]any{
		"ackedBy": "someone-else",
	}, true)
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("repeat ack status = %d, want 200 (idempotent)", resp2.StatusCode)
	}
	var body2 sentinelAlertAckResponse
	if err := json.NewDecoder(resp2.Body).Decode(&body2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body2.Created {
		t.Error("repeat ack Created=true, want false")
	}
	if body2.AcknowledgedBy != "scott" {
		t.Errorf("AcknowledgedBy = %q, want scott (preserved)", body2.AcknowledgedBy)
	}
	if !body2.AcknowledgedAt.Equal(firstAt) {
		t.Errorf("AcknowledgedAt mutated: got %v, want %v", body2.AcknowledgedAt, firstAt)
	}
}

func TestSentinelAckNotFound(t *testing.T) {
	srv, _, _ := sentinelMutTestServer(t)
	resp := doSentinelPOST(t, srv, "/admin/sentinel/alerts/99999/ack", map[string]any{
		"ackedBy": "scott",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestSentinelAckValidation(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:ackvv-aaaaaaaa"
	insertSentinelTestMember(t, store, did, "ackvv.example")
	id := seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "r", Summary: "x",
	})

	// Malformed JSON remains rejected; ackedBy is no longer trusted.
	resp := doSentinelPOST(t, srv, "/admin/sentinel/alerts/"+strconv.FormatInt(id, 10)+"/ack", map[string]any{
		"ackedBy": "  ",
	}, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 because client ackedBy is ignored", resp.StatusCode)
	}

	// Bad id.
	resp2 := doSentinelPOST(t, srv, "/admin/sentinel/alerts/abc/ack", map[string]any{
		"ackedBy": "scott",
	}, true)
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for non-numeric id", resp2.StatusCode)
	}
}

func TestSentinelAckRequiresAuthenticatedModerator(t *testing.T) {
	store := newTestStore(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/sentinel/alerts/1/ack", strings.NewReader(`{"ackedBy":"attacker"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	sentinelAlertAckHandler(store).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ack without authenticated moderator = %d, want 403", rec.Code)
	}
}

func TestSentinelAlertsHandlerFiltersSinceAndStatus(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:filtaaaaaaaaa"
	insertSentinelTestMember(t, store, did, "filt.example")

	now := time.Now().UTC().Truncate(time.Second)
	old := seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "r1", Summary: "old", CreatedAt: now.Add(-3 * time.Hour),
	})
	_ = old
	recent := seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: did, AlertTier: "red", RuleName: "r2", Summary: "recent", CreatedAt: now,
	})
	if _, err := store.AckSentinelAlert(context.Background(), recent, "scott", now.Add(time.Second)); err != nil {
		t.Fatalf("seed ack: %v", err)
	}

	since := now.Add(-time.Hour).Format(time.RFC3339)
	resp, err := http.Get(srv.URL + "/admin/sentinel/alerts?since=" + since + "&status=acked")
	if err != nil {
		t.Fatalf("GET alerts: %v", err)
	}
	defer resp.Body.Close()
	var body sentinelAlertsResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Total != 1 || len(body.Alerts) != 1 || body.Alerts[0].ID != recent {
		t.Errorf("filter combination since+status returned %+v, want only id=%d", body, recent)
	}
}

func TestSentinelMutationsRejectGETOnMutationRoutes(t *testing.T) {
	srv, store, _ := sentinelMutTestServer(t)
	did := "did:plc:methodaaaaaaa"
	insertSentinelTestMember(t, store, did, "method.example")

	// GET /override hits the inspect handler, which is GET on
	// /admin/sentinel/{did} (no /override suffix). The inspect path
	// is for the *DID*, not for /override — so this should 404 or 200
	// against the profile, but never 405. Cover both possibilities.
	resp, err := http.Get(srv.URL + "/admin/sentinel/" + did + "/override")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed {
		t.Errorf("GET /override returned 405; inspect handler should pass through")
	}
}
