// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWithSecurityHeaders_SetsHSTS(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	got := rec.Header().Get("Strict-Transport-Security")
	if got == "" {
		t.Fatalf("Strict-Transport-Security header is missing")
	}

	wantMaxAge := fmt.Sprintf("max-age=%d", 365*24*60*60)
	if !strings.Contains(got, wantMaxAge) {
		t.Errorf("HSTS header = %q, want it to contain %q", got, wantMaxAge)
	}
	if !strings.Contains(got, "includeSubDomains") {
		t.Errorf("HSTS header = %q, want includeSubDomains directive", got)
	}
	if strings.Contains(strings.ToLower(got), "preload") {
		t.Errorf("HSTS header = %q, must NOT advertise preload (removal takes 8-12 weeks)", got)
	}
}

// Headers must be installed before the redirect commits the response.
func TestWithSecurityHeaders_HSTSOnRedirect(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://comail.at/", http.StatusMovedPermanently)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusMovedPermanently {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusMovedPermanently)
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Errorf("redirect response is missing HSTS — header was likely set after WriteHeader")
	}
}

func TestWithSecurityHeaders_PassesThroughBody(t *testing.T) {
	const want = "hello from inner handler"
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(want))
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Body.String(); got != want {
		t.Errorf("body = %q, want %q", got, want)
	}
}

// An inner handler can replace the default HSTS before WriteHeader.
func TestWithSecurityHeaders_DoesNotOverrideInnerHSTS(t *testing.T) {
	const innerHSTS = "max-age=63072000; includeSubDomains; preload"
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", innerHSTS)
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Header().Get("Strict-Transport-Security"); got != innerHSTS {
		t.Errorf("HSTS header = %q, want inner handler's %q to win", got, innerHSTS)
	}
}

func TestWithSecurityHeaders_SetsContentTypeOptions(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
}

func TestWithSecurityHeaders_SetsFrameOptions(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want %q", got, "DENY")
	}
}

func TestWithSecurityHeaders_SetsReferrerPolicyDefault(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Errorf("Referrer-Policy = %q, want %q", got, "strict-origin-when-cross-origin")
	}
}

// Sensitive routes must be able to replace the default with no-referrer.
func TestWithSecurityHeaders_DoesNotOverrideInnerReferrerPolicy(t *testing.T) {
	const innerPolicy = "no-referrer"
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", innerPolicy)
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if got := rec.Header().Get("Referrer-Policy"); got != innerPolicy {
		t.Errorf("Referrer-Policy = %q, want inner handler's %q to win", got, innerPolicy)
	}
}

func TestWithSecurityHeaders_HeadersOnRedirect(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://comail.at/", http.StatusMovedPermanently)
	})

	rec := httptest.NewRecorder()
	withSecurityHeaders(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != http.StatusMovedPermanently {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusMovedPermanently)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("redirect X-Frame-Options = %q, want %q (header was likely set after WriteHeader)", got, "DENY")
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("redirect X-Content-Type-Options = %q, want %q (header was likely set after WriteHeader)", got, "nosniff")
	}
}
