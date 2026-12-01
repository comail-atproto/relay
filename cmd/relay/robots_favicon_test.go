// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleRobotsTxt_ServesPolicy(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	handleRobotsTxt(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "User-agent: *") {
		t.Errorf("body missing User-agent directive:\n%s", body)
	}
	for _, dir := range []string{"/account", "/admin", "/api/", "/enroll", "/u/", "/verify-email"} {
		if !strings.Contains(body, "Disallow: "+dir) {
			t.Errorf("body missing Disallow for %q:\n%s", dir, body)
		}
	}
	// The default-crawler block allows public pages; only the preceding
	// named-bot block may disallow the whole site.
	for _, pub := range []string{"Disallow: /docs", "Disallow: /about"} {
		if strings.Contains(body, pub) {
			t.Errorf("body unexpectedly disallows public surface (%q):\n%s", pub, body)
		}
	}
	starIdx := strings.Index(body, "User-agent: *")
	if starIdx < 0 {
		t.Fatalf("default User-agent: * not found:\n%s", body)
	}
	defaultBlock := body[starIdx:]
	if strings.Contains(defaultBlock, "Disallow: /\n") {
		t.Errorf("default-crawler User-agent: * block must not contain a full-origin Disallow: / — that would take the public marketing site out of search:\n%s", defaultBlock)
	}
}

func TestHandleRobotsTxt_BlocksAITrainingBots(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	handleRobotsTxt(rec, req)
	body := rec.Body.String()

	// Keep the named-bot block before the default-crawler block.
	aiIdx := strings.Index(body, "User-agent: GPTBot")
	starIdx := strings.Index(body, "User-agent: *")
	if aiIdx < 0 {
		t.Fatalf("AI-block sentinel User-agent: GPTBot not found:\n%s", body)
	}
	if starIdx < 0 {
		t.Fatalf("default User-agent: * not found:\n%s", body)
	}
	if aiIdx > starIdx {
		t.Errorf("AI-training block (idx=%d) must precede default User-agent: * (idx=%d) so per-bot Disallow: / scopes correctly", aiIdx, starIdx)
	}

	for _, ua := range []string{
		"GPTBot", "ChatGPT-User", "OAI-SearchBot",
		"ClaudeBot", "anthropic-ai", "Claude-Web", "Claude-User",
		"Google-Extended", "GoogleOther", "CCBot",
		"PerplexityBot", "Bytespider",
		"FacebookBot", "Meta-ExternalAgent",
		"Applebot-Extended", "Amazonbot",
		"cohere-ai", "Diffbot",
	} {
		if !strings.Contains(body, "User-agent: "+ua) {
			t.Errorf("body missing AI-bot User-agent %q:\n%s", ua, body)
		}
	}

	aiBlock := body[aiIdx:starIdx]
	if !strings.Contains(aiBlock, "Disallow: /\n") {
		t.Errorf("AI-bot block missing full-origin Disallow: /\n%s", aiBlock)
	}
}

func TestHandleRobotsTxt_HeadNoBody(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/robots.txt", nil)
	handleRobotsTxt(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD returned a body of %d bytes, want 0", rec.Body.Len())
	}
}

func TestHandleRobotsTxt_RejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/robots.txt", nil)
	handleRobotsTxt(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q, want \"GET, HEAD\"", allow)
	}
}

func TestHandleFaviconICO_RedirectsToBrandIcon(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	handleFaviconICO(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/cammie-icon.png" {
		t.Errorf("Location = %q, want /cammie-icon.png", loc)
	}
}

func TestHandleFaviconICO_RejectsWrites(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/favicon.ico", nil)
	handleFaviconICO(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE status = %d, want 405", rec.Code)
	}
}
