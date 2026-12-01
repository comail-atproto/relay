// SPDX-License-Identifier: AGPL-3.0-or-later

package frontendroutes

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManifestClaimsOnlySafeBuiltPages(t *testing.T) {
	root := t.TempDir()
	for _, page := range []string{"new-page", "api", "signup"} {
		file := filepath.Join(root, page, "index.html")
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("page"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest := filepath.Join(root, "routes.json")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(manifest, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"paths":["/new-page"]}`)
	if !Contains(root, "/new-page") || Contains(root, "/other") || Contains(root, "/api") {
		t.Fatal("unexpected route decision")
	}
	for _, body := range []string{
		`{"paths":["/new-page","/api"]}`,
		`{"paths":["/new-page","/signup"]}`,
		`{"paths":["/new-page","/new-page"]}`,
		`{"paths":["/new-page"],"extra":true}`,
		`{"paths":["/new-page/../api"]}`,
	} {
		write(body)
		if Contains(root, "/new-page") {
			t.Fatalf("accepted invalid manifest: %s", body)
		}
	}
}
