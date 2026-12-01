// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func seedSentinelAlert(t *testing.T, s *relaystore.Store, a relaystore.SentinelAlert) int64 {
	t.Helper()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	id, err := s.InsertSentinelAlert(context.Background(), &a)
	if err != nil {
		t.Fatalf("InsertSentinelAlert: %v", err)
	}
	return id
}

func TestSentinelAlertsHandlerDefaultsToJSON(t *testing.T) {
	store := newTestStore(t)
	insertSentinelTestMember(t, store, "did:plc:alpha", "alpha.example.com")
	seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: "did:plc:alpha", AlertTier: "yellow",
		RuleName: "bounce_surge", Summary: "bounces above threshold",
	})

	srv := httptest.NewServer(sentinelAlertsAdminHandler(store))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/admin/sentinel/alerts")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want JSON", ct)
	}
	var body sentinelAlertsResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Total != 1 || len(body.Alerts) != 1 {
		t.Fatalf("got total=%d alerts=%d, want 1/1", body.Total, len(body.Alerts))
	}
	if body.Alerts[0].DeliveryStatus != "pending" {
		t.Errorf("DeliveryStatus = %q, want pending", body.Alerts[0].DeliveryStatus)
	}
}

func TestSentinelAlertsHandlerFormatJSONOverridesAccept(t *testing.T) {
	// Operators with a browser Accept header still get JSON if they pass
	// ?format=json explicitly. Important for ad-hoc curl/jq use from
	// within a browser DevTools console.
	store := newTestStore(t)
	insertSentinelTestMember(t, store, "did:plc:beta", "beta.example.com")
	seedSentinelAlert(t, store, relaystore.SentinelAlert{
		MemberDID: "did:plc:beta", AlertTier: "yellow",
		RuleName: "off_hours_burst", Summary: "burst outside baseline",
	})

	srv := httptest.NewServer(sentinelAlertsAdminHandler(store))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/sentinel/alerts?format=json", nil)
	req.Header.Set("Accept", "text/html")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json (format=json override)", ct)
	}
}

func TestSentinelAlertsHandlerRejectsNonGET(t *testing.T) {
	store := newTestStore(t)
	srv := httptest.NewServer(sentinelAlertsAdminHandler(store))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/admin/sentinel/alerts", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}
