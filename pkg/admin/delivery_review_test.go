// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestDeliveryReviewRequiresOperatorAndConfiguredQueue(t *testing.T) {
	api := New(nil, "test-admin-token", "relay.example.test")
	for _, tc := range []struct {
		token string
		want  int
	}{{"", http.StatusUnauthorized}, {"test-admin-token", http.StatusServiceUnavailable}} {
		request := httptest.NewRequest(http.MethodGet, "/admin/delivery-review", nil)
		if tc.token != "" {
			request.Header.Set("Authorization", "Bearer "+tc.token)
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Errorf("token=%t: status %d, want %d", tc.token != "", response.Code, tc.want)
		}
	}
}

func deliveryReviewAPI(t *testing.T, status string) (*API, *relay.Queue, *relay.Spool, int64) {
	t.Helper()
	store := preparedAdminStore(t)
	ctx := t.Context()
	did := "did:plc:deliveryreview"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	id, err := store.InsertMessage(ctx, &relaystore.Message{MemberDID: did, FromAddr: "sender@example.test", ToAddr: "recipient@example.test", MessageID: "<delivery-review@example.test>", Status: status, CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	spool := relay.NewSpool(dir)
	entry := &relay.QueueEntry{ID: id, MemberDID: did, From: "sender@example.test", To: relay.NewRecipientFromEmail("recipient@example.test"), Data: []byte("Message-ID: <delivery-review@example.test>\r\nSubject: private review subject\r\n\r\nprivate recovery body\r\n")}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, fmt.Sprintf("%d.msg", id)), filepath.Join(dir, fmt.Sprintf("%d.uncertain", id))); err != nil {
		t.Fatal(err)
	}
	queue := relay.NewQueue(nil, relay.QueueConfig{})
	queue.SetSpool(spool)
	api := New(store, "test-admin-token", "relay.example.test")
	api.SetDeliveryReviewQueue(queue)
	return api, queue, spool, id
}

func reviewRequest(api *API, method, path, body, token string, version ...string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if len(version) > 0 {
		request.Header.Set("If-Match", strconv.Quote(version[0]))
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	return response
}

func TestDeliveryReviewCommandsArePrivateAuditedAndDurable(t *testing.T) {
	for _, action := range []string{"requeue", "discard"} {
		t.Run(action, func(t *testing.T) {
			api, queue, spool, id := deliveryReviewAPI(t, relaystore.MsgQueued)
			path := fmt.Sprintf("/admin/delivery-review/%d", id)
			version := apiReviewVersion(t, queue, id)
			if response := reviewRequest(api, http.MethodPost, path, `{"action":"discard","reason":"reviewed"}`, ""); response.Code != http.StatusUnauthorized {
				t.Errorf("unauthorized mutation = %d", response.Code)
			}
			response := reviewRequest(api, http.MethodGet, "/admin/delivery-review", "", "test-admin-token")
			if response.Code != http.StatusOK {
				t.Fatal(response.Body.String())
			}
			if !strings.Contains(response.Body.String(), "delivery-review@example.test") {
				t.Error("review list lacks receiver correlation ID")
			}
			for _, secret := range []string{"private recovery body", "private review subject", "sender@", "recipient@", "did:plc:"} {
				if strings.Contains(response.Body.String(), secret) {
					t.Errorf("review list exposed %q", secret)
				}
			}
			if response := reviewRequest(api, http.MethodPost, path, `{"action":"requeue"}`, "test-admin-token"); response.Code != http.StatusBadRequest {
				t.Errorf("missing reason = %d", response.Code)
			}
			response = reviewRequest(api, http.MethodPost, path, fmt.Sprintf(`{"action":%q,"reason":"receiver evidence reviewed"}`, action), "test-admin-token", version)
			if response.Code != http.StatusNoContent {
				t.Fatalf("action = %d %s", response.Code, response.Body.String())
			}
			if action == "requeue" {
				if queue.Depth() != 1 {
					t.Errorf("requeue depth = %d", queue.Depth())
				}
				entries, err := spool.LoadAll()
				if err != nil || len(entries) != 1 || !strings.Contains(string(entries[0].Data), "private recovery body") {
					t.Fatalf("requeue body not durable: %v %v", entries, err)
				}
			} else if spool.Exists(id) {
				t.Error("discard retained body")
			}
			audits, err := api.store.ListOperatorActions(t.Context(), 10)
			if err != nil || len(audits) != 1 || audits[0].Action != "request_delivery_review" {
				t.Fatalf("audit=%v error=%v", audits, err)
			}
			// The member endpoint reports uncertainty, including while a reviewed
			// retry is waiting for its next receiver result.
			out := httptest.NewRecorder()
			api.serveSentEmails(out, httptest.NewRequest(http.MethodGet, "/?status=delivery_unknown", nil), "did:plc:deliveryreview")
			var messages []relaystore.Message
			if err := json.Unmarshal(out.Body.Bytes(), &messages); err != nil {
				t.Fatal(err)
			}
			if len(messages) != 1 || messages[0].Status != relaystore.MsgDeliveryUnknown {
				t.Errorf("member result = %s", out.Body.String())
			}
		})
	}
}

func TestDeliveryReviewWillNotResendKnownAcceptedMail(t *testing.T) {
	api, queue, spool, id := deliveryReviewAPI(t, relaystore.MsgSent)
	path := fmt.Sprintf("/admin/delivery-review/%d", id)
	version := apiReviewVersion(t, queue, id)
	response := reviewRequest(api, http.MethodPost, path, `{"action":"requeue","reason":"reviewed"}`, "test-admin-token", version)
	if response.Code != http.StatusConflict || queue.Depth() != 0 || !spool.Exists(id) {
		t.Errorf("known accepted mail was requeued: %d", response.Code)
	}
	message, err := api.store.GetMessage(t.Context(), id)
	if err != nil || message.Status != relaystore.MsgSent {
		t.Errorf("known receipt changed: %+v %v", message, err)
	}
	response = reviewRequest(api, http.MethodPost, path, `{"action":"discard","reason":"known receipt confirmed"}`, "test-admin-token", version)
	if response.Code != http.StatusNoContent || spool.Exists(id) {
		t.Errorf("retained copy not discarded: %d", response.Code)
	}
}

func TestDeliveryReviewRejectsBuildersCredentials(t *testing.T) {
	api, queue, _, id := deliveryReviewAPI(t, relaystore.MsgQueued)
	token := BuildersAPIToken("test-admin-token")
	api.SetBuildersAccess(token, nil)
	response := reviewRequest(api, http.MethodPost, fmt.Sprintf("/admin/delivery-review/%d", id), `{"action":"requeue","reason":"reviewed"}`, string(token))
	if response.Code < 400 || queue.Depth() != 0 {
		t.Errorf("builders credential performed review action: %d", response.Code)
	}
}

func apiReviewVersion(t *testing.T, queue *relay.Queue, id int64) string {
	t.Helper()
	entries, err := queue.ListDeliveryReview()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.ID == id {
			return entry.Version
		}
	}
	t.Fatal("review entry missing")
	return ""
}

func TestDeliveryReviewRequiresCurrentVersion(t *testing.T) {
	api, queue, _, id := deliveryReviewAPI(t, relaystore.MsgQueued)
	path := fmt.Sprintf("/admin/delivery-review/%d", id)
	body := `{"action":"requeue","reason":"receipt reviewed"}`
	if response := reviewRequest(api, http.MethodPost, path, body, "test-admin-token"); response.Code != http.StatusPreconditionRequired {
		t.Errorf("missing version = %d", response.Code)
	}
	if response := reviewRequest(api, http.MethodPost, path, body, "test-admin-token", strings.Repeat("0", 64)); response.Code != http.StatusPreconditionFailed {
		t.Errorf("stale version = %d", response.Code)
	}
	if queue.Depth() != 0 {
		t.Error("failed precondition queued mail")
	}
}
