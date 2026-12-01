// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestFireTestPage_NotConfigured: with no alert ntfy wired, FireTestPage
// returns an error (so the handler can surface "not configured") and
// TestPageEnabled reports false.
func TestFireTestPage_NotConfigured(t *testing.T) {
	a := &API{}
	if a.TestPageEnabled() {
		t.Fatal("TestPageEnabled = true with nothing wired, want false")
	}
	if _, err := a.FireTestPage(context.Background()); err == nil {
		t.Fatal("FireTestPage with no config returned nil error, want error")
	}
}

// TestFireTestPage_PostsHighPriority verifies the real ntfy contract: a POST
// to the configured topic, HTTP Basic auth as comail-deploy-bot, and a high
// Priority header — i.e. the push that actually reaches the operator's device.
func TestFireTestPage_PostsHighPriority(t *testing.T) {
	var (
		gotMethod, gotAuthUser, gotPriority, gotTitle, gotBody string
		gotAuthOK                                              bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuthUser, _, gotAuthOK = r.BasicAuth()
		gotPriority = r.Header.Get("Priority")
		gotTitle = r.Header.Get("Title")
		buf := make([]byte, r.ContentLength)
		r.Body.Read(buf)
		gotBody = string(buf)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := &API{}
	a.SetAlertNtfy(srv.URL, "secret-token")
	if !a.TestPageEnabled() {
		t.Fatal("TestPageEnabled = false after SetAlertNtfy, want true")
	}

	result, err := a.FireTestPage(context.Background())
	if err != nil {
		t.Fatalf("FireTestPage: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %s, want POST", gotMethod)
	}
	if !gotAuthOK || gotAuthUser != "comail-deploy-bot" {
		t.Errorf("basic auth user = %q (ok=%v), want comail-deploy-bot", gotAuthUser, gotAuthOK)
	}
	if gotPriority != "high" {
		t.Errorf("Priority = %q, want high", gotPriority)
	}
	if !strings.Contains(gotTitle, "test page") {
		t.Errorf("Title = %q, want it to mention 'test page'", gotTitle)
	}
	if !strings.Contains(gotBody, "test page") {
		t.Errorf("body = %q, want it to mention 'test page'", gotBody)
	}
	if !strings.Contains(result, srv.URL) {
		t.Errorf("result %q should name the topic %q", result, srv.URL)
	}
}

// TestFireTestPage_ServerError surfaces a non-2xx ntfy response as an error.
func TestFireTestPage_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	a := &API{}
	a.SetAlertNtfy(srv.URL, "bad-token")
	if _, err := a.FireTestPage(context.Background()); err == nil {
		t.Fatal("FireTestPage against 401 returned nil error, want error")
	}
}
