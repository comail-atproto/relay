// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestFireMemberWelcome_EnqueuesWithDomainPayload(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")

	api.FireMemberWelcome(context.Background(), "welcome.example.com", "member@example.com")

	now := time.Now().UTC().Unix()
	claimed, err := store.ClaimPendingNotifications(context.Background(), now, 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("expected 1 enqueued, got %d", len(claimed))
	}
	got := claimed[0]
	if got.Kind != relaystore.NotificationKindWelcome {
		t.Errorf("Kind: want %q got %q", relaystore.NotificationKindWelcome, got.Kind)
	}
	if got.Recipient != "member@example.com" {
		t.Errorf("Recipient: want member@example.com got %q", got.Recipient)
	}
	if d, _ := got.Payload["domain"].(string); d != "welcome.example.com" {
		t.Errorf("Payload[domain]: want welcome.example.com got %v", got.Payload["domain"])
	}
}

func TestFireMemberWelcome_EmptyContactIsNoop(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")

	api.FireMemberWelcome(context.Background(), "welcome.example.com", "")

	now := time.Now().UTC().Unix()
	claimed, _ := store.ClaimPendingNotifications(context.Background(), now, 10)
	if len(claimed) != 0 {
		t.Errorf("expected 0 enqueued when contact_email empty, got %d", len(claimed))
	}
}

func TestFireFBLComplaint_EnqueuesWithPayload(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")
	api.SetOpMailer(nil, "operator@example.com", "")

	api.FireFBLComplaint(context.Background(), "did:plc:fbltest1111111111111aaab", "member.example.com", "gmail.com", "abuse", "gmail")

	now := time.Now().UTC().Unix()
	claimed, err := store.ClaimPendingNotifications(context.Background(), now, 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotifications: %v", err)
	}
	if len(claimed) != 1 {
		t.Fatalf("expected 1 enqueued, got %d", len(claimed))
	}
	got := claimed[0]
	if got.Kind != relaystore.NotificationKindFBLComplaint {
		t.Errorf("Kind: want %q got %q", relaystore.NotificationKindFBLComplaint, got.Kind)
	}
	if got.Recipient != "operator@example.com" {
		t.Errorf("Recipient: want operator@example.com got %q", got.Recipient)
	}
	if v, _ := got.Payload["memberDID"].(string); v != "did:plc:fbltest1111111111111aaab" {
		t.Errorf("Payload[memberDID]: want did:plc:fbltest1111111111111aaab got %v", got.Payload["memberDID"])
	}
	if v, _ := got.Payload["senderDomain"].(string); v != "member.example.com" {
		t.Errorf("Payload[senderDomain]: want member.example.com got %v", got.Payload["senderDomain"])
	}
	if v, _ := got.Payload["feedbackType"].(string); v != "abuse" {
		t.Errorf("Payload[feedbackType]: want abuse got %v", got.Payload["feedbackType"])
	}
	if v, _ := got.Payload["provider"].(string); v != "gmail" {
		t.Errorf("Payload[provider]: want gmail got %v", got.Payload["provider"])
	}
}

func TestFireFBLComplaint_NoForwardIsNoop(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")

	api.FireFBLComplaint(context.Background(), "did:plc:fbltest1111111111111aaab", "member.example.com", "gmail.com", "abuse", "gmail")

	now := time.Now().UTC().Unix()
	claimed, _ := store.ClaimPendingNotifications(context.Background(), now, 10)
	if len(claimed) != 0 {
		t.Errorf("expected 0 enqueued when no operator forward, got %d", len(claimed))
	}
}

// Queue kinds must select the matching mail template.
func TestDeliverNotificationRoutesByKind(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")

	cap := &capturedSend{}
	mailer := relay.NewOpMailer(relay.OpMailContext{RelayDomain: "atmos.email"}, nil, cap.send)
	api.SetOpMailer(mailer, "", "")

	// Welcome delivery.
	if err := api.DeliverNotification(context.Background(), relaystore.Notification{
		Kind:      relaystore.NotificationKindWelcome,
		Recipient: "welcome@example.com",
		Payload:   map[string]any{"domain": "w.example.com"},
	}); err != nil {
		t.Fatalf("welcome delivery: %v", err)
	}
	if !bytes.Contains(cap.lastData, []byte("w.example.com")) {
		t.Errorf("welcome body missing domain: %s", cap.lastData)
	}

	// Key-regenerated delivery.
	if err := api.DeliverNotification(context.Background(), relaystore.Notification{
		Kind:      relaystore.NotificationKindKeyRegenerated,
		Recipient: "ops@example.com",
		Payload:   map[string]any{"domain": "k.example.com"},
	}); err != nil {
		t.Fatalf("key-regenerated delivery: %v", err)
	}
	if !bytes.Contains(cap.lastData, []byte("k.example.com")) {
		t.Errorf("key-regenerated body missing domain: %s", cap.lastData)
	}

	// FBL complaint delivery.
	if err := api.DeliverNotification(context.Background(), relaystore.Notification{
		Kind:      relaystore.NotificationKindFBLComplaint,
		Recipient: "ops@example.com",
		Payload: map[string]any{
			"memberDID":       "did:plc:test123",
			"senderDomain":    "complaint.example.com",
			"recipientDomain": "gmail.com",
			"feedbackType":    "abuse",
			"provider":        "gmail",
		},
	}); err != nil {
		t.Fatalf("fbl_complaint delivery: %v", err)
	}
	if !bytes.Contains(cap.lastData, []byte("complaint.example.com")) {
		t.Errorf("fbl_complaint body missing domain: %s", cap.lastData)
	}
	if !bytes.Contains(cap.lastData, []byte("did:plc:test123")) {
		t.Errorf("fbl_complaint body missing DID: %s", cap.lastData)
	}

	// Unknown kind must surface an error so the row dead-letters
	// rather than being silently eaten.
	err := api.DeliverNotification(context.Background(), relaystore.Notification{
		Kind:      "mystery",
		Recipient: "ops@example.com",
	})
	if err == nil {
		t.Fatalf("expected error for unknown kind, got nil")
	}
}

// Missing mail configuration must preserve failed deliveries for retry/dead-lettering.
func TestDeliverNotificationFailsWithoutMailer(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")

	err := api.DeliverNotification(context.Background(), relaystore.Notification{
		Kind:      relaystore.NotificationKindWelcome,
		Recipient: "member@example.com",
		Payload:   map[string]any{"domain": "ex.com"},
	})
	if err == nil {
		t.Errorf("expected error when mailer is nil, got nil")
	}
}

// TestDeadLetterEndpoint_AuthAndContent covers the HTTP surface:
// admin-token-gated, GET-only, returns the expected JSON shape once a
// row has hit the cap.
func TestDeadLetterEndpoint_AuthAndContent(t *testing.T) {
	api, store := testAdminAPI(t)

	// Seed a dead-letter row by running a worker against a
	// permanent-failing deliver for MaxNotificationAttempts iterations.
	_, err := store.EnqueueNotification(context.Background(), relaystore.NotificationKindWelcome, "dead@example.com", map[string]any{"domain": "dl.example.com"})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	deliver := func(ctx context.Context, n relaystore.Notification) error { return errors.New("nope") }
	w := notify.NewQueueWorker(store, deliver, time.Second)
	baseTime := time.Now().UTC()
	for i := 0; i < relaystore.MaxNotificationAttempts; i++ {
		w.NowFnForTest(baseTime.Add(time.Duration(i) * 10 * time.Hour))
		w.RunOnce(context.Background())
	}

	// No auth = 401.
	req := httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	rr := httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("no-auth: want 401 got %d", rr.Code)
	}

	// PUT is unsupported; POST is reserved for replay.
	req = httptest.NewRequest(http.MethodPut, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr = httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("put: want 405 got %d", rr.Code)
	}

	// Happy path.
	req = httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr = httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("ok: want 200 got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp DeadLetterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 1 {
		t.Fatalf("Count: want 1 got %d", resp.Count)
	}
	if len(resp.Notifications) != 1 {
		t.Fatalf("Notifications: want 1 got %d", len(resp.Notifications))
	}
	n := resp.Notifications[0]
	if n.Kind != relaystore.NotificationKindWelcome {
		t.Errorf("Kind: want %q got %q", relaystore.NotificationKindWelcome, n.Kind)
	}
	if n.Recipient != "dead@example.com" {
		t.Errorf("Recipient: want dead@example.com got %q", n.Recipient)
	}
	if n.Attempts != relaystore.MaxNotificationAttempts {
		t.Errorf("Attempts: want %d got %d", relaystore.MaxNotificationAttempts, n.Attempts)
	}
	if n.LastError != "nope" {
		t.Errorf("LastError: want %q got %q", "nope", n.LastError)
	}
}

// TestDeadLetterEndpoint_Purge covers the DELETE verb: auth-gated,
// validates the id param, 404s an unknown id, and on success removes the
// row so a subsequent GET no longer lists it.
func TestDeadLetterEndpoint_Purge(t *testing.T) {
	api, store := testAdminAPI(t)

	// Seed one dead-letter row.
	id, err := store.EnqueueNotification(context.Background(), relaystore.NotificationKindSignupVerification, "dead@example.com", map[string]any{"handle": "x.bsky.social"})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	deliver := func(ctx context.Context, n relaystore.Notification) error { return errors.New("nope") }
	w := notify.NewQueueWorker(store, deliver, time.Second)
	baseTime := time.Now().UTC()
	for i := 0; i < relaystore.MaxNotificationAttempts; i++ {
		w.NowFnForTest(baseTime.Add(time.Duration(i) * 10 * time.Hour))
		w.RunOnce(context.Background())
	}

	// authedDelete issues a DELETE with the admin token and returns the
	// status code.
	authedDelete := func(url string) int {
		req := httptest.NewRequest(http.MethodDelete, url, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		rr := httptest.NewRecorder()
		api.ServeHTTP(rr, req)
		return rr.Code
	}

	// No auth = 401.
	rr := httptest.NewRecorder()
	api.ServeHTTP(rr, httptest.NewRequest(http.MethodDelete, "/admin/notifications/dead-letter?id=1", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("no-auth delete: want 401 got %d", rr.Code)
	}

	// Missing id = 400.
	if code := authedDelete("/admin/notifications/dead-letter"); code != http.StatusBadRequest {
		t.Errorf("missing id: want 400 got %d", code)
	}
	// Non-numeric id = 400.
	if code := authedDelete("/admin/notifications/dead-letter?id=abc"); code != http.StatusBadRequest {
		t.Errorf("bad id: want 400 got %d", code)
	}
	// Unknown id = 404.
	if code := authedDelete("/admin/notifications/dead-letter?id=999999"); code != http.StatusNotFound {
		t.Errorf("unknown id: want 404 got %d", code)
	}
	// Happy path = 204.
	if code := authedDelete(fmt.Sprintf("/admin/notifications/dead-letter?id=%d", id)); code != http.StatusNoContent {
		t.Fatalf("purge: want 204 got %d", code)
	}
	// Second purge of same id = 404 (idempotent, nothing left).
	if code := authedDelete(fmt.Sprintf("/admin/notifications/dead-letter?id=%d", id)); code != http.StatusNotFound {
		t.Errorf("second purge: want 404 got %d", code)
	}

	// GET must now show an empty list.
	req := httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr = httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	var resp DeadLetterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 0 {
		t.Errorf("Count after purge: want 0 got %d", resp.Count)
	}
}

// Replay must restore a dead-letter row to the live queue with a fresh delivery budget.
func TestDeadLetterEndpoint_Redrive(t *testing.T) {
	api, store := testAdminAPI(t)

	// Seed one dead-letter row via a permanently-failing deliver.
	id, err := store.EnqueueNotification(context.Background(), relaystore.NotificationKindWelcome, "revive@example.com", map[string]any{"domain": "revive.example.com"})
	if err != nil {
		t.Fatalf("EnqueueNotification: %v", err)
	}
	failing := func(ctx context.Context, n relaystore.Notification) error { return errors.New("tls broke") }
	w := notify.NewQueueWorker(store, failing, time.Second)
	baseTime := time.Now().UTC()
	for i := 0; i < relaystore.MaxNotificationAttempts; i++ {
		w.NowFnForTest(baseTime.Add(time.Duration(i) * 10 * time.Hour))
		w.RunOnce(context.Background())
	}

	authedPost := func(url string) int {
		req := httptest.NewRequest(http.MethodPost, url, nil)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		rr := httptest.NewRecorder()
		api.ServeHTTP(rr, req)
		return rr.Code
	}

	// No auth = 401.
	rr := httptest.NewRecorder()
	api.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/admin/notifications/dead-letter?id=1", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("no-auth post: want 401 got %d", rr.Code)
	}
	// Missing id = 400.
	if code := authedPost("/admin/notifications/dead-letter"); code != http.StatusBadRequest {
		t.Errorf("missing id: want 400 got %d", code)
	}
	// Non-numeric id = 400.
	if code := authedPost("/admin/notifications/dead-letter?id=abc"); code != http.StatusBadRequest {
		t.Errorf("bad id: want 400 got %d", code)
	}
	// Unknown id = 404.
	if code := authedPost("/admin/notifications/dead-letter?id=999999"); code != http.StatusNotFound {
		t.Errorf("unknown id: want 404 got %d", code)
	}
	// Happy path = 204.
	if code := authedPost(fmt.Sprintf("/admin/notifications/dead-letter?id=%d", id)); code != http.StatusNoContent {
		t.Fatalf("redrive: want 204 got %d", code)
	}
	// Second redrive of the same id = 404 (row is live now).
	if code := authedPost(fmt.Sprintf("/admin/notifications/dead-letter?id=%d", id)); code != http.StatusNotFound {
		t.Errorf("second redrive: want 404 got %d", code)
	}

	// The dead-letter list is empty again.
	req := httptest.NewRequest(http.MethodGet, "/admin/notifications/dead-letter", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rr = httptest.NewRecorder()
	api.ServeHTTP(rr, req)
	var resp DeadLetterResponse
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Count != 0 {
		t.Errorf("Count after redrive: want 0 got %d", resp.Count)
	}

	// Restored delivery drains the replayed row.
	var delivered []int64
	working := func(ctx context.Context, n relaystore.Notification) error {
		delivered = append(delivered, n.ID)
		return nil
	}
	w2 := notify.NewQueueWorker(store, working, time.Second)
	w2.NowFnForTest(time.Now().UTC().Add(time.Minute))
	w2.RunOnce(context.Background())
	if len(delivered) != 1 || delivered[0] != id {
		t.Errorf("re-driven row not delivered by worker: got %v want [%d]", delivered, id)
	}
}
