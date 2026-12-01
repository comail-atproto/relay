// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersSendTestResultsRequireDomainOwnership(t *testing.T) {
	api, store := testAccountAPI(t)
	seedAliasMember(t, store, "did:plc:results-owner", "owner.test")
	seedAliasMember(t, store, "did:plc:results-foreign", "foreign.test")
	if _, err := store.RecordSendTest(t.Context(), "owner.test", "seed@example.test", "owned-message", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordSendTest(t.Context(), "foreign.test", "private@example.test", "foreign-message", time.Now()); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped-token", verifier)
	proof, err := issuer.Issue("did:plc:results-owner", "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path string
		want         int
	}{
		{"GET", "owner.test/test-results?limit=1", 200},
		{"GET", "foreign.test/test-results", 404},
		{"GET", "missing.test/test-results", 404},
		{"POST", "owner.test/test-results", 403},
		{"POST", "owner.test/test-result", 403},
		{"POST", "owner.test/send-test", 403},
		{"GET", "owner.test/warmup-eligible", 403},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/builders/v1/admin/domain/"+test.path, nil)
			request.Header.Set("Authorization", "Bearer scoped-token")
			request.Header.Set("X-Comail-Account-Session", proof)
			request.Header.Set("User-Agent", "browser")
			response := httptest.NewRecorder()
			api.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
			if response.Code == 200 {
				var rows []struct {
					MessageID string `json:"messageId"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &rows); err != nil {
					t.Fatal(err)
				}
				if len(rows) != 1 || rows[0].MessageID != "owned-message" {
					t.Fatalf("unexpected test results: %+v", rows)
				}
				if response.Header().Get("X-Comail-Builders-API-Version") != "1" {
					t.Fatal("missing versioned response")
				}
			}
		})
	}
}
