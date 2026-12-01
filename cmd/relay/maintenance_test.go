// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func passthroughHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PASSTHROUGH:" + r.URL.Path))
	})
}

func newTestGate(t *testing.T) (*MaintenanceGate, string) {
	t.Helper()
	dir := t.TempDir()
	flagPath := filepath.Join(dir, "maintenance.flag")
	gate, err := newMaintenanceGate(flagPath, passthroughHandler(t))
	if err != nil {
		t.Fatalf("newMaintenanceGate: %v", err)
	}
	return gate, flagPath
}

func TestMaintenanceGate_InactiveByDefault(t *testing.T) {
	gate, _ := newTestGate(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	gate.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	if !strings.HasPrefix(rr.Body.String(), "PASSTHROUGH:") {
		t.Errorf("body = %q, want passthrough", rr.Body.String())
	}
}

func TestMaintenanceGate_ActiveServes503(t *testing.T) {
	gate, flagPath := newTestGate(t)
	if err := os.WriteFile(flagPath, []byte("on\n"), 0o644); err != nil {
		t.Fatalf("create flag: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	rr := httptest.NewRecorder()
	gate.ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if ra := rr.Header().Get("Retry-After"); ra == "" {
		t.Errorf("Retry-After is empty; expected a back-off hint")
	}
	body := rr.Body.String()
	if !strings.Contains(body, "data:font/woff2;base64,") {
		t.Error("maintenance fonts must be embedded with the page")
	}
	if count := strings.Count(body, `aria-label="comail"`); count != 2 {
		t.Errorf("maintenance page has %d outlined wordmarks; want header and footer", count)
	}
	if !strings.Contains(body, "We&#39;ll be right back") &&
		!strings.Contains(body, "We'll be right back") {
		t.Errorf("body missing maintenance headline (first 200 bytes): %q", body[:min(200, len(body))])
	}
	// Inline the mascot so the maintenance page needs no asset request
	// that the same gate would reject.
	if !strings.Contains(body, "data:image/webp;base64,") {
		t.Errorf("mascot was not inlined as a data URL in the body")
	}
	if strings.HasPrefix(body, "PASSTHROUGH:") {
		t.Errorf("passthrough body leaked through active gate")
	}
}

func TestMaintenanceGate_HealthzExemptWhenActive(t *testing.T) {
	gate, flagPath := newTestGate(t)
	if err := os.WriteFile(flagPath, []byte("on\n"), 0o644); err != nil {
		t.Fatalf("create flag: %v", err)
	}

	for _, p := range []string{"/healthz", "/version"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		gate.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("path %s: status = %d, want 200 (exempt path must reach next handler)", p, rr.Code)
		}
		if !strings.HasPrefix(rr.Body.String(), "PASSTHROUGH:") {
			t.Errorf("path %s: body = %q, want passthrough", p, rr.Body.String())
		}
	}
}

func TestMaintenanceGate_TogglesAtRuntime(t *testing.T) {
	gate, flagPath := newTestGate(t)

	rr := httptest.NewRecorder()
	gate.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("initial state: status = %d, want 200", rr.Code)
	}

	if err := os.WriteFile(flagPath, nil, 0o644); err != nil {
		t.Fatalf("touch flag: %v", err)
	}
	rr = httptest.NewRecorder()
	gate.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("after touch: status = %d, want 503", rr.Code)
	}

	if err := os.Remove(flagPath); err != nil {
		t.Fatalf("remove flag: %v", err)
	}
	rr = httptest.NewRecorder()
	gate.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Errorf("after remove: status = %d, want 200", rr.Code)
	}
}
