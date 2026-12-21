// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHandleSitemapXML_ServesXML pins that /sitemap.xml returns a
// well-formed sitemaps.org 0.9 urlset with absolute comail.at URLs that
// cover the homepage, the docs overview, and at least one deep doc page.
func TestHandleSitemapXML_ServesXML(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	handleSitemapXML(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/xml") {
		t.Errorf("Content-Type = %q, want application/xml", ct)
	}

	body := rec.Body.String()
	if !strings.HasPrefix(body, xml.Header) {
		t.Errorf("body missing XML declaration:\n%s", body)
	}

	// Must parse as a real urlset and carry the expected schema.
	var set sitemapURLSet
	if err := xml.Unmarshal([]byte(body), &set); err != nil {
		t.Fatalf("sitemap is not well-formed XML: %v\n%s", err, body)
	}
	if set.Xmlns != "http://www.sitemaps.org/schemas/sitemap/0.9" {
		t.Errorf("xmlns = %q, want sitemaps.org 0.9", set.Xmlns)
	}

	locs := make(map[string]bool, len(set.URLs))
	for _, u := range set.URLs {
		if !strings.HasPrefix(u.Loc, "https://comail.at") && !strings.HasPrefix(u.Loc, "https://docs.comail.at") {
			t.Errorf("loc %q is not an absolute comail URL", u.Loc)
		}
		locs[u.Loc] = true
	}
	for _, want := range []string{
		"https://comail.at/",
		"https://comail.at/about",
		"https://docs.comail.at/docs",
		"https://docs.comail.at/docs/reputation-portability",
	} {
		if !locs[want] {
			t.Errorf("sitemap missing expected loc %q", want)
		}
	}

	// Private + paid-gated surfaces must never be advertised.
	for _, forbidden := range []string{
		"https://comail.at/account",
		"https://comail.at/enroll",
		"https://comail.at/admin",
		"https://comail.at/pricing",
		"https://comail.at/verify-email",
	} {
		if locs[forbidden] {
			t.Errorf("sitemap unexpectedly advertises private/gated %q", forbidden)
		}
	}
}

// TestHandleSitemapXML_HeadNoBody pins HEAD returns headers but no body.
func TestHandleSitemapXML_HeadNoBody(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/sitemap.xml", nil)
	handleSitemapXML(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD returned a body of %d bytes, want 0", rec.Body.Len())
	}
}

// TestHandleSitemapXML_RejectsWrites pins non-GET/HEAD methods get 405.
func TestHandleSitemapXML_RejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sitemap.xml", nil)
	handleSitemapXML(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q, want \"GET, HEAD\"", allow)
	}
}

// TestRobotsTxt_AdvertisesSitemap pins that robots.txt points crawlers
// at the sitemap so it is discoverable without manual submission.
func TestRobotsTxt_AdvertisesSitemap(t *testing.T) {
	if !strings.Contains(robotsTxt, "Sitemap: https://comail.at/sitemap.xml") {
		t.Errorf("robots.txt missing Sitemap directive:\n%s", robotsTxt)
	}
}
