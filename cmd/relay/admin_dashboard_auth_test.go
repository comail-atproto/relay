// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Auth coverage for the HTML operator dashboard (chainlink #1056/#1266).
//
// The dashboard gate (requireDashboardAuthWithIdentity) is now atproto-ONLY: a
// request is granted iff it carries a valid operator-session cookie for a DID
// that is currently an operator. The former Tailscale-User-Login allowlist and
// dashboard bearer-token paths were removed (#1266) — these tests pin that they
// no longer grant, that a valid cookie does, and that the mux applies the gate.
// The private network gate and the /admin/dev/* + flags/newsletter machine APIs
// (bearer) are separate surfaces and unchanged.

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

const dashTestUA = "DashGateTestUA/1.0"

// newDashGateAuth builds an in-memory store + a matched issuer/verifier backing
// the operator atproto-session cookie path.
func newDashGateAuth(t *testing.T) (*relaystore.Store, *sessions.Issuer, *sessions.Verifier) {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatalf("rand: %v", err)
	}
	iss, err := sessions.NewIssuer(secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	ver, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return store, iss, ver
}

// operatorCookieReq builds a GET /ui/ request carrying a valid operator-session
// cookie for did, UA-bound to dashTestUA.
func operatorCookieReq(t *testing.T, iss *sessions.Issuer, did string) *http.Request {
	t.Helper()
	tok, err := iss.IssueWithTTL(did, "", "", dashTestUA, sessions.FlowOperator, 12*time.Hour)
	if err != nil {
		t.Fatalf("issue operator ticket: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req.Header.Set("User-Agent", dashTestUA)
	req.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: tok})
	return req
}

// TestDashboardGate_GrantsValidOperatorCookie: a valid operator-session cookie
// for a DID that IS an operator → 200, handler reached.
func TestDashboardGate_GrantsValidOperatorCookie(t *testing.T) {
	store, iss, ver := newDashGateAuth(t)
	did := "did:plc:operator11111111111111"
	if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, string(operator.RoleAdmin), "test"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	inner, reached := reachRecorder()
	h := requireDashboardAuthWithIdentity(ver, store, iss, nil, inner)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, operatorCookieReq(t, iss, did))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid operator cookie: code = %d, want 200", rec.Code)
	}
	if !*reached {
		t.Fatal("valid operator cookie: handler not reached")
	}
}

// TestDashboardGate_DeniesNonOperatorCookie: a validly-signed cookie for a DID
// that is NOT an operator → denied (per-request role lookup).
func TestDashboardGate_DeniesNonOperatorCookie(t *testing.T) {
	store, iss, ver := newDashGateAuth(t)
	inner, reached := reachRecorder()
	h := requireDashboardAuthWithIdentity(ver, store, iss, nil, inner)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, operatorCookieReq(t, iss, "did:plc:notanoperator2222222"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-operator cookie: code = %d, want 401", rec.Code)
	}
	if *reached {
		t.Fatal("non-operator cookie: handler must not be reached")
	}
}

// TestDashboardGate_RemovedPathsNoLongerGrant pins #1266: a Tailscale-User-Login
// header and a Bearer token — the two paths we removed — must NOT grant the
// dashboard. No cookie is present, so only a removed path could have granted.
func TestDashboardGate_RemovedPathsNoLongerGrant(t *testing.T) {
	store, _, ver := newDashGateAuth(t)
	inner, reached := reachRecorder()
	h := requireDashboardAuthWithIdentity(ver, store, nil, nil, inner)

	cases := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"tailscale identity header", func(r *http.Request) {
			r.Header.Set("Tailscale-User-Login", "operator@example.com")
			r.RemoteAddr = "127.0.0.1:5555"
		}},
		{"bearer admin token", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer any-admin-token")
		}},
		{"no credentials", func(*http.Request) {}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			*reached = false
			req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
			c.mutate(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: code = %d, want 401 (path removed)", c.name, rec.Code)
			}
			if *reached {
				t.Fatalf("%s: handler reached — a removed path still grants!", c.name)
			}
		})
	}
}

// TestDashboardGate_BrowserNavRedirectsToLogin: an unauthenticated browser GET
// (Accept: text/html) is sent to the sign-in page, not a bare 401.
func TestDashboardGate_BrowserNavRedirectsToLogin(t *testing.T) {
	store, _, ver := newDashGateAuth(t)
	inner, _ := reachRecorder()
	h := requireDashboardAuthWithIdentity(ver, store, nil, nil, inner)

	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/operator/login" {
		t.Fatalf("browser nav: code = %d Location = %q, want 303 + /operator/login", rec.Code, rec.Header().Get("Location"))
	}
}

// TestDashboardGate_NilVerifierDenies: with no session auth configured the
// dashboard is deny-all (fail-closed), even with a cookie present.
func TestDashboardGate_NilVerifierDenies(t *testing.T) {
	inner, reached := reachRecorder()
	h := requireDashboardAuthWithIdentity(nil, nil, nil, nil, inner)
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: "anything"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || *reached {
		t.Fatalf("nil verifier: code = %d reached = %v, want 401 + not reached", rec.Code, *reached)
	}
}

// reachRecorder returns a stand-in dashboard handler that records whether it
// was reached, so the tests can prove the auth gate runs BEFORE it.
func reachRecorder() (http.Handler, *bool) {
	reached := new(bool)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusOK)
	})
	return h, reached
}

func TestRequireDashboardAuth_RejectsUnauthenticated(t *testing.T) {
	inner, reached := reachRecorder()
	h := requireDashboardAuth([]string{"secret-token", ""}, inner)

	cases := []struct {
		name string
		auth string
		want int
	}{
		{"no header", "", http.StatusUnauthorized},
		{"wrong token", "Bearer nope", http.StatusUnauthorized},
		{"not bearer scheme", "secret-token", http.StatusUnauthorized},
		{"empty bearer", "Bearer ", http.StatusUnauthorized},
		{"correct token", "Bearer secret-token", http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			*reached = false
			req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
			if c.auth != "" {
				req.Header.Set("Authorization", c.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("auth %q: code = %d, want %d", c.auth, rec.Code, c.want)
			}
			wantReached := c.want == http.StatusOK
			if *reached != wantReached {
				t.Fatalf("auth %q: handler reached = %v, want %v", c.auth, *reached, wantReached)
			}
		})
	}
}

func TestRequireDashboardAuth_AcceptsPreviousToken(t *testing.T) {
	inner, reached := reachRecorder()
	// Mirrors the JSON API's primary+previous dual-token acceptance during
	// zero-downtime rotation.
	h := requireDashboardAuth([]string{"new-primary", "old-previous"}, inner)
	req := httptest.NewRequest(http.MethodGet, "/admin/events", nil)
	req.Header.Set("Authorization", "Bearer old-previous")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !*reached {
		t.Fatalf("previous token: code = %d reached = %v, want 200 + reached", rec.Code, *reached)
	}
}

func TestRequireDashboardAuth_EmptyTokensFailClosed(t *testing.T) {
	inner, reached := reachRecorder()
	// No admin token configured → reject EVERY request.
	h := requireDashboardAuth([]string{"", ""}, inner)
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req.Header.Set("Authorization", "Bearer anything")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || *reached {
		t.Fatalf("empty tokens: code = %d reached = %v, want 401 + not reached", rec.Code, *reached)
	}
}

// TestOperatorIdentityGateProtectsRegisteredMachineHandlers proves the shim applies the
// atproto gate to handlers registered via BOTH Handle and HandleFunc: without a
// cookie → 401; with a valid operator cookie → the handler runs.
func TestOperatorIdentityGateProtectsRegisteredMachineHandlers(t *testing.T) {
	store, iss, ver := newDashGateAuth(t)
	did := "did:plc:muxoperator33333333333"
	if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, string(operator.RoleAdmin), "test"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	under := http.NewServeMux()

	handleReached := new(bool)
	handleFuncReached := new(bool)
	under.Handle("/admin/handle", requireDashboardAuthWithIdentity(ver, store, iss, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { *handleReached = true })))
	under.Handle("/admin/handlefunc", requireDashboardAuthWithIdentity(ver, store, iss, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { *handleFuncReached = true })))

	for _, path := range []string{"/admin/handle", "/admin/handlefunc"} {
		// No cookie → 401, handler not reached.
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		under.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without cookie: code = %d, want 401", path, rec.Code)
		}

		// Valid operator cookie → reaches handler.
		tok, err := iss.IssueWithTTL(did, "", "", dashTestUA, sessions.FlowOperator, 12*time.Hour)
		if err != nil {
			t.Fatalf("issue ticket: %v", err)
		}
		req2 := httptest.NewRequest(http.MethodGet, path, nil)
		req2.Header.Set("User-Agent", dashTestUA)
		req2.AddCookie(&http.Cookie{Name: sessions.OperatorCookieName, Value: tok})
		rec2 := httptest.NewRecorder()
		under.ServeHTTP(rec2, req2)
		if rec2.Code == http.StatusUnauthorized {
			t.Errorf("%s with valid operator cookie: got 401, want handler reached", path)
		}
	}
	if !*handleReached || !*handleFuncReached {
		t.Fatalf("authed requests did not reach handlers: Handle=%v HandleFunc=%v", *handleReached, *handleFuncReached)
	}
}

// TestAdminAddrDefault_IsLoopback pins the M6 bind-address fix: omitting
// adminAddr must default to loopback, NOT 0.0.0.0 (":8080").
func TestAdminAddrDefault_IsLoopback(t *testing.T) {
	t.Setenv("ADMIN_ADDR", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"labelerURL":"https://labeler.example","accountsDatabasePath":"/tmp/accounts.sqlite"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.AdminAddr != "127.0.0.1:8080" {
		t.Fatalf("default AdminAddr = %q, want 127.0.0.1:8080 (loopback, not 0.0.0.0)", cfg.AdminAddr)
	}
}
