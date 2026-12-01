// SPDX-License-Identifier: AGPL-3.0-or-later

package frontenderrors

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleErrorShellRequiresServerGateAndFallsBack(t *testing.T) {
	public, builders := t.TempDir(), t.TempDir()
	write := func(root, rel, body string) {
		t.Helper()
		name := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(public, "404.html", "public error")
	write(builders, "account/console/error-shells/404/index.html", "private error")
	write(builders, "account/console/error-shells/500/index.html", "private failure")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	request := func(allowed bool) string {
		h := Wrap(next, public, builders, func(*http.Request) bool { return allowed })
		req := httptest.NewRequest(http.MethodGet, "/account/console/missing", nil)
		req.Header.Set("Accept", "text/html")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("status %d", rr.Code)
		}
		return rr.Body.String()
	}
	if body := request(false); !strings.Contains(body, "public error") {
		t.Fatal(body)
	}
	if body := request(true); !strings.Contains(body, "private error") {
		t.Fatal(body)
	}
	if err := os.Remove(filepath.Join(builders, "account/console/error-shells/500/index.html")); err != nil {
		t.Fatal(err)
	}
	if body := request(true); !strings.Contains(body, "public error") {
		t.Fatal(body)
	}
	if !Ready(public, builders) || Ready(public, filepath.Join(builders, "missing")) {
		t.Fatal("root readiness")
	}
}
