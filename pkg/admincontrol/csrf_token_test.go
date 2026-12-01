// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testCSRFCfg() CSRFTokenConfig {
	return CSRFTokenConfig{
		CookieName: "sentinel_csrf",
		HeaderName: "X-Sentinel-CSRF",
		Secure:     false,
	}
}

func TestIssueTokenSetsCookieWhenAbsent(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	tok, err := IssueToken(w, r, testCSRFCfg())
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if tok == "" {
		t.Fatal("expected non-empty token")
	}
	resp := w.Result()
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "sentinel_csrf" {
		t.Errorf("cookie name = %q, want sentinel_csrf", c.Name)
	}
	if c.Value != tok {
		t.Errorf("cookie value = %q, want %q", c.Value, tok)
	}
	if !c.HttpOnly {
		t.Error("cookie not HttpOnly")
	}
	if c.Path != "/" {
		t.Errorf("cookie Path = %q, want /", c.Path)
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie SameSite = %v, want Strict", c.SameSite)
	}
}

func TestIssueTokenReusesExistingCookie(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "sentinel_csrf", Value: "existing-tok"})
	tok, err := IssueToken(w, r, testCSRFCfg())
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if tok != "existing-tok" {
		t.Errorf("got %q, want existing-tok", tok)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("IssueToken set a new cookie when one was already present")
	}
}

func TestValidateDoubleSubmitOK(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.AddCookie(&http.Cookie{Name: "sentinel_csrf", Value: "abc123"})
	r.Header.Set("X-Sentinel-CSRF", "abc123")
	if err := ValidateDoubleSubmit(r, testCSRFCfg()); err != nil {
		t.Errorf("expected ok, got %v", err)
	}
}

func TestValidateDoubleSubmitMissingHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.AddCookie(&http.Cookie{Name: "sentinel_csrf", Value: "abc123"})
	if err := ValidateDoubleSubmit(r, testCSRFCfg()); !errors.Is(err, ErrCSRFTokenMissing) {
		t.Errorf("err = %v, want ErrCSRFTokenMissing", err)
	}
}

func TestValidateDoubleSubmitMissingCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("X-Sentinel-CSRF", "abc123")
	if err := ValidateDoubleSubmit(r, testCSRFCfg()); !errors.Is(err, ErrCSRFTokenMissing) {
		t.Errorf("err = %v, want ErrCSRFTokenMissing", err)
	}
}

func TestValidateDoubleSubmitMismatch(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.AddCookie(&http.Cookie{Name: "sentinel_csrf", Value: "abc123"})
	r.Header.Set("X-Sentinel-CSRF", "xyz789")
	if err := ValidateDoubleSubmit(r, testCSRFCfg()); !errors.Is(err, ErrCSRFTokenMismatch) {
		t.Errorf("err = %v, want ErrCSRFTokenMismatch", err)
	}
}

func TestRequireDoubleSubmitTokenPassesSafeMethods(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { called = true })
	h := RequireDoubleSubmitToken(testCSRFCfg())(next)

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !called {
		t.Error("safe-method GET was rejected")
	}
}

func TestRequireDoubleSubmitTokenRejectsUnsafeWithoutToken(t *testing.T) {
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("next handler should not be called")
	})
	h := RequireDoubleSubmitToken(testCSRFCfg())(next)

	r := httptest.NewRequest(http.MethodPost, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Result().StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Result().StatusCode)
	}
}

func TestRequireDoubleSubmitTokenAcceptsValidToken(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { called = true })
	h := RequireDoubleSubmitToken(testCSRFCfg())(next)

	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
	r.AddCookie(&http.Cookie{Name: "sentinel_csrf", Value: "tok"})
	r.Header.Set("X-Sentinel-CSRF", "tok")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !called {
		t.Errorf("next handler not called; status=%d body=%s", w.Result().StatusCode, w.Body.String())
	}
}

func TestNewCSRFTokenIsUnique(t *testing.T) {
	a, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken: %v", err)
	}
	b, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken: %v", err)
	}
	if a == b {
		t.Error("two consecutive tokens collided — entropy source broken")
	}
	if len(a) < 32 {
		t.Errorf("token too short: %d bytes", len(a))
	}
}
