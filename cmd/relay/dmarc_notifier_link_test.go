// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Tests for chainlink #977 (Gitea issue #1385): dmarcWebhookNotifier
// must include the canonical /ui/members deep link in the notify.Event
// it fires, so the operator webhook payload carries an actionable URL.
//
// DMARC events are domain-level (no member DID), so the link points to
// the members list page rather than a specific member page.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestDMARCWebhookNotifier_CarriesAdminURL(t *testing.T) {
	var mu sync.Mutex
	var captured notify.Event
	var wg sync.WaitGroup
	wg.Add(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(body, &captured)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		wg.Done()
	}))
	defer srv.Close()

	const reviewBase = "https://admin.example.com"
	sender := notify.NewSender(srv.URL, "")
	notifier := dmarcWebhookNotifier{sender: sender, reviewBaseURL: reviewBase}

	if err := notifier.Notify(context.Background(), relay.DMARCAlertWarning, "sender.example.com", "fail rate 12.5%"); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("webhook call did not complete within 5s")
	}

	mu.Lock()
	defer mu.Unlock()
	want := reviewBase + "/ui/members"
	if captured.AdminURL != want {
		t.Errorf("AdminURL=%q, want %q", captured.AdminURL, want)
	}
	if captured.Kind != notify.KindDMARCWarning {
		t.Errorf("Kind=%q, want %q", captured.Kind, notify.KindDMARCWarning)
	}
}

func TestDMARCWebhookNotifier_CriticalCarriesAdminURL(t *testing.T) {
	var mu sync.Mutex
	var captured notify.Event
	var wg sync.WaitGroup
	wg.Add(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(body, &captured)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		wg.Done()
	}))
	defer srv.Close()

	const reviewBase = "https://admin.example.test"
	sender := notify.NewSender(srv.URL, "")
	notifier := dmarcWebhookNotifier{sender: sender, reviewBaseURL: reviewBase}

	if err := notifier.Notify(context.Background(), relay.DMARCAlertCritical, "bad.example.com", "fail rate 30%"); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("webhook call did not complete within 5s")
	}

	mu.Lock()
	defer mu.Unlock()
	want := reviewBase + "/ui/members"
	if captured.AdminURL != want {
		t.Errorf("AdminURL=%q, want %q", captured.AdminURL, want)
	}
	if captured.Kind != notify.KindDMARCFailure {
		t.Errorf("Kind=%q, want %q", captured.Kind, notify.KindDMARCFailure)
	}
}
