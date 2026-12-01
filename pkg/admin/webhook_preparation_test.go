// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreparedWebhooksRejectMissingOrForeignProof(t *testing.T) {
	for _, did := range []string{"", "did:plc:foreign"} {
		w := httptest.NewRecorder()
		(&API{}).serveOutboundWebhooks(w, consolePreparationRequest(http.MethodPost, "/", did), "did:plc:owner")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("proof %q: status = %d, want 401", did, w.Code)
		}
	}
}

func TestPreparedWebhookSenderKeyCannotAuthorizeOtherAccountRoutes(t *testing.T) {
	for _, path := range []string{"/admin/account/member/did:plc:owner/data-export", "/admin/account/member/did:plc:owner/webhooks/1/other"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Comail-Sender-Key", "sender-key-canary")
		if (&API{}).authorizeWebhookSenderKey(r) {
			t.Fatalf("sender key authorized %q", path)
		}
	}
}
