// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/comail-atproto/comail-relay/internal/frontenderrors"
	"github.com/comail-atproto/comail-relay/internal/frontendroutes"
)

var sitemapReleaseLink = regexp.MustCompile(`^releases/([0-9a-f]{40}-[0-9a-f]{16}|v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))/dist$`)
var sitemapDocsPath = regexp.MustCompile(`^/docs(?:/[a-z0-9][a-z0-9-]*)*$`)

// releasedSitemapHandler reads the sitemap from the same completed public
// release used by the static web sidecar. The symlink is resolved once per
// request so an activation cannot mix one release's body with another ID.
func releasedSitemapHandler(publicRoot, buildersRoot string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !frontenderrors.Ready(publicRoot, buildersRoot) {
			handleSitemapXML(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		link, err := os.Readlink(publicRoot)
		match := sitemapReleaseLink.FindStringSubmatch(link)
		if err != nil || match == nil {
			http.Error(w, "sitemap release unavailable", http.StatusServiceUnavailable)
			return
		}
		release := filepath.Join(filepath.Dir(publicRoot), "releases", match[1])
		marker, err := os.Lstat(filepath.Join(release, ".complete"))
		if err != nil || !marker.Mode().IsRegular() {
			http.Error(w, "sitemap release unavailable", http.StatusServiceUnavailable)
			return
		}
		file := filepath.Join(release, "dist", "sitemap.xml")
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1024*1024 {
			http.Error(w, "sitemap release unavailable", http.StatusServiceUnavailable)
			return
		}
		opened, err := os.Open(file)
		if err != nil {
			http.Error(w, "sitemap release unavailable", http.StatusServiceUnavailable)
			return
		}
		defer opened.Close()
		body, err := io.ReadAll(io.LimitReader(opened, 1024*1024+1))
		if err != nil || len(body) > 1024*1024 || !validReleasedSitemap(body, filepath.Join(release, "dist")) {
			http.Error(w, "sitemap release unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("X-Comail-Frontend-Release", match[1])
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	}
}

func validReleasedSitemap(body []byte, root string) bool {
	var document sitemapURLSet
	decoder := xml.NewDecoder(bytes.NewReader(body))
	if decoder.Decode(&document) != nil || decoder.Decode(new(any)) != io.EOF ||
		document.XMLName.Local != "urlset" ||
		document.Xmlns != "http://www.sitemaps.org/schemas/sitemap/0.9" ||
		len(document.URLs) == 0 || len(document.URLs) > 4096 {
		return false
	}
	for _, entry := range document.URLs {
		parsed, err := url.Parse(entry.Loc)
		if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Port() != "" ||
			parsed.RawQuery != "" || parsed.Fragment != "" || parsed.EscapedPath() != parsed.Path {
			return false
		}
		path := parsed.Path
		switch parsed.Host {
		case "comail.at":
			known := false
			for _, marketing := range sitemapMarketingPaths {
				known = known || path == marketing
			}
			if !known && !frontendroutes.Contains(root, path) {
				return false
			}
		case "docs.comail.at":
			if !sitemapDocsPath.MatchString(path) {
				return false
			}
		default:
			return false
		}
		page := "index.html"
		if path != "/" {
			page = filepath.Join(strings.TrimPrefix(path, "/"), "index.html")
		}
		info, err := os.Lstat(filepath.Join(root, page))
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}
