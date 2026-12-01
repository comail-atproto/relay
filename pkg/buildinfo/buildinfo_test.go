// SPDX-License-Identifier: AGPL-3.0-or-later

package buildinfo

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// saveAndRestore captures the package-global build identity so each
// test can mutate it freely without bleeding into siblings.
func saveAndRestore(t *testing.T) {
	t.Helper()
	saved := struct{ v, c, b string }{Version, Commit, BuildDate}
	savedReceiptPath := receiptPath
	receiptPath = filepath.Join(t.TempDir(), "missing-receipt.json")
	t.Cleanup(func() {
		Version, Commit, BuildDate = saved.v, saved.c, saved.b
		receiptPath = savedReceiptPath
	})
}

// applyEnvOverrides mirrors the init() logic so the override path can
// be tested without spawning a child process.
func applyEnvOverrides(commit, buildDate string) {
	if v := strings.TrimSpace(commit); v != "" {
		Commit = v
	}
	if v := strings.TrimSpace(buildDate); v != "" {
		BuildDate = v
	}
}

func TestShortFormatsVersionAndCommit(t *testing.T) {
	saveAndRestore(t)

	Version = "0.1.0"
	Commit = "abcdef1234567890"
	BuildDate = "2026-05-13"

	got := Short()
	want := "v0.1.0 · abcdef12"
	if got != want {
		t.Fatalf("Short()=%q want %q", got, want)
	}
}

func TestLoadEnvironmentOverridesVersionCommitAndDate(t *testing.T) {
	saved := struct{ v, c, b string }{Version, Commit, BuildDate}
	t.Cleanup(func() { Version, Commit, BuildDate = saved.v, saved.c, saved.b })
	t.Setenv("COMAIL_VERSION", "0.99.1")
	t.Setenv("COMAIL_COMMIT", "abcdef0123456789")
	t.Setenv("COMAIL_BUILD_DATE", "2026-07-21T18:00:00Z")
	loadEnvironment()
	if Version != "0.99.1" || Commit != "abcdef0123456789" || BuildDate != "2026-07-21T18:00:00Z" {
		t.Fatalf("environment buildinfo = %q %q %q", Version, Commit, BuildDate)
	}
}

func TestShortTrimsVersionWhitespace(t *testing.T) {
	saveAndRestore(t)

	Version = "0.1.0\n"
	Commit = "abc"
	got := Short()
	want := "v0.1.0 · abc"
	if got != want {
		t.Fatalf("Short()=%q want %q", got, want)
	}
}

func TestShortOmitsCommitWhenEmpty(t *testing.T) {
	saveAndRestore(t)
	Version = "0.1.0"
	Commit = ""

	if got, want := Short(), "v0.1.0"; got != want {
		t.Fatalf("Short()=%q want %q", got, want)
	}
}

func TestShortOmitsCommitWhenWhitespaceOnly(t *testing.T) {
	saveAndRestore(t)
	Version = "0.1.0"
	Commit = "  \n"

	if got, want := Short(), "v0.1.0"; got != want {
		t.Fatalf("Short()=%q want %q", got, want)
	}
}

func TestHandlerServesJSON(t *testing.T) {
	saveAndRestore(t)

	Version = "0.1.0"
	Commit = "deadbeef"
	BuildDate = "2026-05-13T12:34:56Z"

	h := Handler("relay")
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/version", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type=%q want application/json", ct)
	}
	body, _ := io.ReadAll(rec.Body)
	var got Info
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v body=%q", err, body)
	}
	if got.Service != "relay" || got.Version != "0.1.0" || got.Commit != "deadbeef" {
		t.Fatalf("unexpected info: %+v", got)
	}
}

func TestHandlerAllowsVersionReadsFromComailFrontends(t *testing.T) {
	h := Handler("relay")
	for _, origin := range []string{
		"https://docs.comail.at",
		"https://build.comail.at",
	} {
		t.Run(origin, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/version", nil)
			req.Header.Set("Origin", origin)

			h(rec, req)

			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, origin)
			}
			if got := rec.Header().Values("Vary"); len(got) != 1 || got[0] != "Origin" {
				t.Fatalf("Vary = %q, want [Origin]", got)
			}
		})
	}
}

func TestHandlerDoesNotAllowUnknownVersionOrigin(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/version", nil)
	req.Header.Set("Origin", "https://example.com")

	Handler("relay")(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want Origin", got)
	}
}

func TestHandlerHEADOmitsBody(t *testing.T) {
	h := Handler("web")
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodHead, "/version", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	if got := rec.Body.Len(); got != 0 {
		t.Fatalf("HEAD body len=%d want 0", got)
	}
}

func TestHandlerRejectsPOST(t *testing.T) {
	h := Handler("web")
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/version", nil))

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("Allow=%q want GET, HEAD", got)
	}
}

// Empty Commit/BuildDate must be omitted from JSON entirely so a dev
// build doesn't ship `"commit":""` to ops dashboards.
func TestHandlerOmitsEmptyCommitAndBuildDate(t *testing.T) {
	saveAndRestore(t)
	Version = "0.1.0"
	Commit = ""
	BuildDate = ""

	h := Handler("web")
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/version", nil))

	body, _ := io.ReadAll(rec.Body)
	s := string(body)
	if strings.Contains(s, "commit") {
		t.Fatalf("body still has commit field: %s", s)
	}
	if strings.Contains(s, "build_date") {
		t.Fatalf("body still has build_date field: %s", s)
	}
	if !strings.Contains(s, `"version":"0.1.0"`) {
		t.Fatalf("body missing version: %s", s)
	}
}

func TestEnvOverrideRequiresNonEmpty(t *testing.T) {
	saveAndRestore(t)
	Commit = "ldflags-default"
	BuildDate = "ldflags-default"

	// Empty / whitespace env values must NOT clobber the ldflags
	// values — otherwise a misconfigured EnvironmentFile would erase
	// the build manifest entirely.
	applyEnvOverrides("", "  \n")

	if Commit != "ldflags-default" {
		t.Fatalf("empty env clobbered Commit: got %q", Commit)
	}
	if BuildDate != "ldflags-default" {
		t.Fatalf("whitespace env clobbered BuildDate: got %q", BuildDate)
	}
}

func TestEnvOverrideReplacesLdflags(t *testing.T) {
	saveAndRestore(t)
	Commit = ""
	BuildDate = ""

	applyEnvOverrides("5c3c1481abcdef", "2026-05-14T03:04:05Z")

	if Commit != "5c3c1481abcdef" {
		t.Fatalf("Commit=%q want override", Commit)
	}
	if BuildDate != "2026-05-14T03:04:05Z" {
		t.Fatalf("BuildDate=%q want override", BuildDate)
	}
}
