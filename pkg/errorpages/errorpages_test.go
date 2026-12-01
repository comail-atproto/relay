// SPDX-License-Identifier: AGPL-3.0-or-later

package errorpages

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestDist seeds a minimal dist tree with the two shells under
// a temp dir and returns the absolute path. Standalone here so the
// shared package keeps its fixtures local.
func writeTestDist(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"404.html": "<html><body data-test=not-found></body></html>",
		"500.html": "<html><body data-test=server-error></body></html>",
		"account/console/error-shells/404/index.html": "<html><body data-test=console-not-found></body></html>",
		"account/console/error-shells/500/index.html": "<html><body data-test=console-server-error></body></html>",
	}
	for rel, body := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	return root
}

func TestWrapWithConsole_SelectsConsoleShellOnlyWhenAuthorized(t *testing.T) {
	root := writeTestDist(t)
	wrapped := WrapWithConsole(http.HandlerFunc(http.NotFound), root, func(r *http.Request) bool {
		return r.Header.Get("X-Test-Console") == "allowed"
	})

	for _, tc := range []struct {
		name       string
		authorized bool
		want       string
		notWant    string
	}{
		{name: "authorized console", authorized: true, want: "data-test=console-not-found", notWant: "data-test=not-found"},
		{name: "public fallback", authorized: false, want: "data-test=not-found", notWant: "data-test=console-not-found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := htmlGET("/missing")
			if tc.authorized {
				req.Header.Set("X-Test-Console", "allowed")
			}
			rr := httptest.NewRecorder()
			wrapped.ServeHTTP(rr, req)
			if rr.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", rr.Code)
			}
			if !strings.Contains(rr.Body.String(), tc.want) || strings.Contains(rr.Body.String(), tc.notWant) {
				t.Fatalf("body = %q, want %q without %q", rr.Body.String(), tc.want, tc.notWant)
			}
		})
	}
}

func TestWrapWithConsole_Console500AndMissingShellFallback(t *testing.T) {
	root := writeTestDist(t)
	boom := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	wrapped := WrapWithConsole(boom, root, func(*http.Request) bool { return true })
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, htmlGET("/broken"))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "data-test=console-server-error") {
		t.Fatalf("console 500 = (%d, %q), want console shell", rr.Code, rr.Body.String())
	}

	if err := os.Remove(filepath.Join(root, "account", "console", "error-shells", "404", "index.html")); err != nil {
		t.Fatal(err)
	}
	wrapped = WrapWithConsole(http.HandlerFunc(http.NotFound), root, func(*http.Request) bool { return true })
	rr = httptest.NewRecorder()
	wrapped.ServeHTTP(rr, htmlGET("/missing-console-shell"))
	if !strings.Contains(rr.Body.String(), "data-test=not-found") {
		t.Fatalf("missing console shell body = %q, want public fallback", rr.Body.String())
	}
}

func htmlGET(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	return req
}

// TestWrap_NotFoundSubstitutes verifies that a downstream 404 from an
// HTML-accepting client is rewritten to the Astro shell with text/html
// content-type, while the 404 status is preserved.
func TestWrap_NotFoundSubstitutes(t *testing.T) {
	root := writeTestDist(t)
	wrapped := Wrap(http.HandlerFunc(http.NotFound), root)

	req := htmlGET("/no-such-page")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "data-test=not-found") {
		t.Errorf("body did not contain 404 shell marker: %q", rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
}

// TestWrap_NonBrowserPassesThrough confirms that a client without
// text/html in Accept (curl-default, JSON APIs) continues to receive
// http.NotFound's plain body — the substitution must not bleed into
// scripted clients or telemetry probes.
func TestWrap_NonBrowserPassesThrough(t *testing.T) {
	root := writeTestDist(t)
	wrapped := Wrap(http.HandlerFunc(http.NotFound), root)

	req := httptest.NewRequest(http.MethodGet, "/no-such-page", nil)
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "data-test=not-found") {
		t.Errorf("body unexpectedly contained Astro shell: %q", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "404 page not found") {
		t.Errorf("body missing plain NotFound message: %q", rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/no-such-page", nil)
	req.Header.Set("Accept", "application/json")
	rr = httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)
	if strings.Contains(rr.Body.String(), "data-test=not-found") {
		t.Errorf("application/json Accept got HTML shell: %q", rr.Body.String())
	}
}

// TestWrap_PanicBecomes500Shell verifies that a panic inside the
// wrapped handler is recovered and rendered as the 500 shell rather
// than reaching the client as Go's default error page.
func TestWrap_PanicBecomes500Shell(t *testing.T) {
	root := writeTestDist(t)
	wrapped := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("synthetic test panic")
	}), root)

	req := htmlGET("/anything")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "data-test=server-error") {
		t.Errorf("body did not contain 500 shell marker: %q", rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
}

// TestWrap_ExplicitInternalErrorSubstitutes covers downstream handlers
// that call http.Error(w, "...", 500) explicitly (no panic). The
// intercept still fires because we key off the status code, not the
// panic-recovery branch.
func TestWrap_ExplicitInternalErrorSubstitutes(t *testing.T) {
	root := writeTestDist(t)
	wrapped := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}), root)

	req := htmlGET("/anything")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "data-test=server-error") {
		t.Errorf("body did not contain 500 shell marker: %q", rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "boom") {
		t.Errorf("buffered downstream body leaked through substituted shell: %q", rr.Body.String())
	}
}

// TestWrap_2xxPassesThroughVerbatim — non-error responses must be
// forwarded with their original headers and body intact. The wrapper
// is invisible on the happy path.
func TestWrap_2xxPassesThroughVerbatim(t *testing.T) {
	root := writeTestDist(t)
	wrapped := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Custom", "preserved")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("happy path body"))
	}), root)

	req := htmlGET("/")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
	if rr.Body.String() != "happy path body" {
		t.Errorf("body = %q, want verbatim passthrough", rr.Body.String())
	}
	if got := rr.Header().Get("X-Custom"); got != "preserved" {
		t.Errorf("X-Custom = %q, want preserved (downstream headers must reach client)", got)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain (downstream wins on non-error)", ct)
	}
}

// TestWrap_NoDistFallsBack — when the dist tree is absent (dev box
// without `npm run build`, or relay configured with empty
// FrontendDistDir), the wrapper must fall back to the downstream's
// buffered response rather than serving an empty body. Same fail-
// graceful behavior as staticHandler.
func TestWrap_NoDistFallsBack(t *testing.T) {
	wrapped := Wrap(http.HandlerFunc(http.NotFound), "")

	req := htmlGET("/no-such-page")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "404 page not found") {
		t.Errorf("body missing plain NotFound fallback: %q", rr.Body.String())
	}
}
