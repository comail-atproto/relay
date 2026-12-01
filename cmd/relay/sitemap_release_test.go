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

func TestReleasedSitemapUsesSelectedPublicPages(t *testing.T) {
	for _, id := range []string{strings.Repeat("a", 40) + "-" + strings.Repeat("b", 16), "v1.2.3"} {
		t.Run(id, func(t *testing.T) { testReleasedSitemapUsesSelectedPublicPages(t, id) })
	}
}

func testReleasedSitemapUsesSelectedPublicPages(t *testing.T, id string) {
	root := t.TempDir()
	publicRoot := filepath.Join(root, "public")
	release := filepath.Join(publicRoot, "releases", id)
	if err := os.MkdirAll(filepath.Join(release, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(release, ".complete"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	sitemap := `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://comail.at/new-page</loc></url><url><loc>https://docs.comail.at/docs/new-guide</loc></url></urlset>`
	if err := os.WriteFile(filepath.Join(release, "dist", "sitemap.xml"), []byte(sitemap), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"new-page/index.html", "docs/new-guide/index.html"} {
		file := filepath.Join(release, "dist", path)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("<html></html>"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(release, "dist", "routes.json"), []byte(`{"paths":["/new-page"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", id, "dist"), filepath.Join(publicRoot, "current")); err != nil {
		t.Fatal(err)
	}
	buildersRoot := t.TempDir()
	handler := releasedSitemapHandler(filepath.Join(publicRoot, "current"), buildersRoot)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(method, "/sitemap.xml", nil))
		if rr.Code != http.StatusOK || rr.Header().Get("X-Comail-Frontend-Release") != id ||
			rr.Header().Get("Content-Type") != "application/xml; charset=utf-8" {
			t.Fatalf("%s: status=%d headers=%v", method, rr.Code, rr.Header())
		}
		if method == http.MethodGet && (!strings.Contains(rr.Body.String(), "/new-page") || !strings.Contains(rr.Body.String(), "/docs/new-guide")) {
			t.Fatal("selected sitemap omitted a new page")
		}
		if method == http.MethodHead && rr.Body.Len() != 0 {
			t.Fatal("HEAD returned a body")
		}
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/sitemap.xml", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status=%d", post.Code)
	}
	legacy := httptest.NewRecorder()
	releasedSitemapHandler(filepath.Join(publicRoot, "current"), "").ServeHTTP(legacy, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if !strings.Contains(legacy.Body.String(), "https://comail.at/about") || strings.Contains(legacy.Body.String(), "/new-page") {
		t.Fatal("unseeded mode did not use legacy sitemap")
	}
	if err := os.Remove(filepath.Join(release, "dist", "sitemap.xml")); err != nil {
		t.Fatal(err)
	}
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if missing.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing selected sitemap status=%d", missing.Code)
	}
}

func TestReleasedSitemapValidatesInventoryAndBound(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "account"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "account", "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	makeXML := func(loc string, count int) []byte {
		return []byte(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` +
			strings.Repeat("<url><loc>"+loc+"</loc></url>", count) + "</urlset>")
	}
	if !validReleasedSitemap(makeXML("https://comail.at/", 257), root) {
		t.Fatal("a valid sitemap with more than 256 pages was rejected")
	}
	if validReleasedSitemap(makeXML("https://comail.at/", 4097), root) {
		t.Fatal("oversized sitemap inventory was accepted")
	}
	for _, loc := range []string{"https://comail.at/account", "https://evil.example/",
		"https://docs.comail.at/docs/missing", "https://comail.at/%61ccount"} {
		if validReleasedSitemap(makeXML(loc, 1), root) {
			t.Errorf("invalid sitemap URL accepted: %s", loc)
		}
	}
	if validReleasedSitemap([]byte("<urlset>broken"), root) {
		t.Fatal("malformed XML was accepted")
	}
}
