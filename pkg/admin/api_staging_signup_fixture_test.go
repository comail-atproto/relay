// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestStagingSignupFixtureInspection(t *testing.T) {
	api, store := testAdminAPI(t)
	const fixture = "did:plc:aaaaaaaaaaaaaaaas75hjk3n"
	api.SetStagingSignupFixture(true, fixture, func(context.Context, string) bool { return true })
	for _, enrolled := range []bool{false, true} {
		if enrolled {
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{DID: fixture, Status: relaystore.StatusNoDomain, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest(http.MethodGet, "/admin/staging/signup-fixture/"+fixture, nil)
		r.Header.Set("Authorization", "Bearer test-admin-token")
		out := httptest.NewRecorder()
		api.ServeHTTP(out, r)
		var data map[string]any
		if out.Code != 200 || out.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(out.Body.Bytes(), &data) != nil {
			t.Fatalf("inspection unavailable: %d", out.Code)
		}
		if len(data) != 4 || data["did"] != fixture || data["environment"] != "staging" || data["enrolled"] != enrolled || data["buildersConsoleAdmitted"] != true {
			t.Fatal("inspection does not bind live member and admission")
		}
	}
}

func TestStagingSignupFixtureInspectionBoundaries(t *testing.T) {
	const fixture = "did:plc:aaaaaaaaaaaaaaaas75hjk3n"
	for _, mode := range []string{"production", "no-auth", "foreign", "unknown-admission", "not-admitted", "store-error"} {
		t.Run(mode, func(t *testing.T) {
			api, store := testAdminAPI(t)
			var gate func(context.Context, string) bool = func(context.Context, string) bool { return mode != "not-admitted" }
			if mode == "unknown-admission" {
				gate = nil
			}
			api.SetStagingSignupFixture(mode != "production", fixture, gate)
			if mode == "store-error" {
				_ = store.Close()
			}
			target := fixture
			if mode == "foreign" {
				target = "did:plc:aaaaaaaaaaaaaaaasy2thfmy"
			}
			request := httptest.NewRequest(http.MethodGet, "/admin/staging/signup-fixture/"+target, nil)
			if mode != "no-auth" {
				request.Header.Set("Authorization", "Bearer test-admin-token")
			}
			out := httptest.NewRecorder()
			api.ServeHTTP(out, request)
			want := map[string]int{"production": 404, "no-auth": 401, "foreign": 403, "unknown-admission": 503, "not-admitted": 200, "store-error": 500}[mode]
			if out.Code != want {
				t.Fatalf("boundary %s returned %d, want %d", mode, out.Code, want)
			}
			if mode != "production" && out.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("fixture result can be cached")
			}
			if mode == "not-admitted" {
				var data map[string]any
				if json.Unmarshal(out.Body.Bytes(), &data) != nil || data["buildersConsoleAdmitted"] != false {
					t.Fatal("source fixture bypassed admission")
				}
			}
		})
	}
}
