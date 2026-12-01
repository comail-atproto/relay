// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/routes"
)

// Dead-letter results must link to the private dashboard panel.
func TestDeadLetterNotification_CarriesLink(t *testing.T) {
	api, store := testAdminAPI(t)
	const adminBase = "https://admin.example.com"
	api.SetOpMailer(nil, "", adminBase)

	_, err := store.EnqueueNotification(context.Background(),
		relaystore.NotificationKindWelcome, "dead@example.com",
		map[string]any{"domain": "dl.example.com"})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	deliver := func(_ context.Context, _ relaystore.Notification) error {
		return errors.New("always fail")
	}
	w := notify.NewQueueWorker(store, deliver, time.Second)
	baseTime := time.Now().UTC()
	for i := 0; i < relaystore.MaxNotificationAttempts; i++ {
		w.NowFnForTest(baseTime.Add(time.Duration(i) * 10 * time.Hour))
		w.RunOnce(context.Background())
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr := httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	var resp DeadLetterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 1 {
		t.Fatalf("Count=%d, want 1", resp.Count)
	}
	n := resp.Notifications[0]
	want := adminBase + "/ui/#dashboard-stats"
	if n.Link != want {
		t.Errorf("Link=%q, want %q", n.Link, want)
	}
}

// Review links must use the configured private admin base URL.
func TestDeadLetterNotification_LinkUsesReviewBaseURL(t *testing.T) {
	api, store := testAdminAPI(t)
	const adminBase = "https://admin.example.test"
	api.SetOpMailer(nil, "", adminBase)

	_, err := store.EnqueueNotification(context.Background(),
		relaystore.NotificationKindKeyRegenerated, "ops@example.com",
		map[string]any{"domain": "x.example.com"})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	deliver := func(_ context.Context, _ relaystore.Notification) error {
		return errors.New("fail")
	}
	w := notify.NewQueueWorker(store, deliver, time.Second)
	baseTime := time.Now().UTC()
	for i := 0; i < relaystore.MaxNotificationAttempts; i++ {
		w.NowFnForTest(baseTime.Add(time.Duration(i) * 10 * time.Hour))
		w.RunOnce(context.Background())
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr := httptest.NewRecorder()
	api.ServeHTTP(rr, req)

	var resp DeadLetterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Notifications) == 0 {
		t.Fatal("expected at least 1 dead-letter notification")
	}
	want := adminBase + "/ui/#dashboard-stats"
	if got := resp.Notifications[0].Link; got != want {
		t.Errorf("Link=%q, want %q", got, want)
	}
}

// The panel link must resolve to a GET route in the canonical inventory.
func TestDeadLetterPanelPath_ExistsInRouteInventory(t *testing.T) {
	u, err := url.Parse(deadLetterPanelPath)
	if err != nil {
		t.Fatalf("deadLetterPanelPath %q does not parse: %v", deadLetterPanelPath, err)
	}
	path := u.Path // fragment (#dashboard-stats) stripped — not part of routing

	var matched *routes.Route
	for _, rt := range routes.Inventory() {
		if rt.Group != routes.MuxRelayAdmin {
			continue
		}
		if rt.Method != "GET" && rt.Method != "ANY" {
			continue
		}
		if rt.Pattern == path || (rt.IsPrefix() && strings.HasPrefix(path, rt.Pattern)) {
			rt := rt
			matched = &rt
			break
		}
	}
	if matched == nil {
		t.Fatalf("deadLetterPanelPath %q (path %q) matches no GET/ANY relay-admin route in internal/routes Inventory()", deadLetterPanelPath, path)
	}

	// The purge action is not a page that can be opened from a notification.
	if strings.HasPrefix(path, "/ui/notifications/dead-letter") {
		t.Fatalf("deadLetterPanelPath %q points at the dead-letter purge prefix, which has no GET page", deadLetterPanelPath)
	}
}
