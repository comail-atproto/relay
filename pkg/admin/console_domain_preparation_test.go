// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func consolePreparationRequest(method, path, did string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if did != "" {
		r = r.WithContext(context.WithValue(r.Context(), buildersAccountSessionContextKey{}, &sessions.Verified{DID: did, Handle: "member.example"}))
	}
	return r
}

func TestConsolePreparedReadsRequireProofBeforeStoreAccess(t *testing.T) {
	a := &API{}
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request){
		"domain":       func(w http.ResponseWriter, r *http.Request) { a.serveConsoleDomainState(w, r, "owned.example") },
		"verification": func(w http.ResponseWriter, r *http.Request) { a.serveConsoleVerifyState(w, r, "owned.example") },
		"marque":       func(w http.ResponseWriter, r *http.Request) { a.serveMarqueProbe(w, r, "did:plc:owner") },
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler(w, consolePreparationRequest(http.MethodGet, "/", ""))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}

func TestConsolePreparedDomainReadsConcealForeignOwnership(t *testing.T) {
	a, store := testAccountAPI(t)
	owner, foreign, domain := seedOwnershipMembers(t, store)
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request, string){
		"domain":       a.serveConsoleDomainState,
		"verification": a.serveConsoleVerifyState,
	} {
		for _, did := range []string{owner, foreign} {
			t.Run(name+"/"+did, func(t *testing.T) {
				w := httptest.NewRecorder()
				handler(w, consolePreparationRequest(http.MethodGet, "/", did), domain)
				if did == foreign {
					if w.Code != http.StatusNotFound {
						t.Fatalf("foreign status = %d, want 404", w.Code)
					}
					return
				}
				if w.Code != http.StatusOK {
					t.Fatalf("owner status = %d: %s", w.Code, w.Body.String())
				}
				var payload map[string]json.RawMessage
				if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"APIKeyHash", "DKIMRSAPriv", "DKIMEdPriv"} {
					if _, exists := payload[key]; exists {
						t.Fatalf("private field %q in console response", key)
					}
				}
			})
		}
	}
}

func TestConsolePreparedMarquePurchasesWithoutProvider(t *testing.T) {
	a := &API{}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		w := httptest.NewRecorder()
		a.serveMarquePurchases(w, consolePreparationRequest(method, "/", "did:plc:owner"), "did:plc:owner")
		if method == http.MethodPost {
			if w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST status = %d, want 405", w.Code)
			}
			continue
		}
		var response MarquePurchasesResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Purchases == nil || len(response.Purchases) != 0 {
			t.Fatalf("missing provider response = %d %s", w.Code, w.Body.String())
		}
	}
}
