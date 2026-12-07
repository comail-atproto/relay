// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInboxDomainProvisionMetrics(t *testing.T) {
	for _, path := range []string{"provision", "usage"} {
		for _, tc := range []struct {
			name, outcome string
			status        int
		}{
			{"provisioned", "success", http.StatusOK},
			{"foreign owner", "refused", http.StatusConflict},
			{"store unavailable", "error", http.StatusServiceUnavailable},
			{"wrong credential", "", http.StatusUnauthorized},
			{"invalid claim", "", http.StatusBadRequest},
			{"authority refused", "", http.StatusForbidden},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				api, store := testAccountAPI(t)
				metrics := relay.NewMetrics(prometheus.NewRegistry())
				api.SetInboxDomainSigningMetric(metrics.InboxDomainSigning)
				api.SetInboxDomainProvisionToken(strings.Repeat("w", 32))
				api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return nil })
				body := `{"did":"did:web:owner.example","domain":"private.example.test","claim_id":"` + strings.Repeat("a", 64) + `","in_use":true}`
				if path == "provision" {
					body = strings.Replace(body, `,"in_use":true`, "", 1)
				}
				request := func(body, token string) *httptest.ResponseRecorder {
					r := httptest.NewRequest(http.MethodPost, "/internal/inbox/v1/domains/"+path, strings.NewReader(body))
					r.Header.Set("Authorization", "Bearer "+token)
					w := httptest.NewRecorder()
					api.ServeHTTP(w, r)
					return w
				}
				token := strings.Repeat("w", 32)
				switch tc.name {
				case "foreign owner":
					if w := request(body, token); w.Code != http.StatusOK {
						t.Fatalf("seed claim: %d %s", w.Code, w.Body)
					}
					body = strings.Replace(body, "did:web:owner.example", "did:web:other.example", 1)
				case "store unavailable":
					if err := store.Close(); err != nil {
						t.Fatal(err)
					}
				case "wrong credential":
					token = "invalid"
				case "invalid claim":
					body = strings.Replace(body, strings.Repeat("a", 64), "private-claim", 1)
				case "authority refused":
					api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return ErrInboxDomainNotAuthorized })
				}
				before := map[[2]string]float64{}
				for _, operation := range []string{"authorize_provision", "authorize_send", "provision"} {
					for _, outcome := range []string{"success", "refused", "error"} {
						before[[2]string{operation, outcome}] = testutil.ToFloat64(metrics.InboxDomainSigning.WithLabelValues(operation, outcome))
					}
				}
				if w := request(body, token); w.Code != tc.status {
					t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body)
				}
				for labels, value := range before {
					want := float64(0)
					if labels[0] == "provision" && labels[1] == tc.outcome {
						want = 1
					}
					if delta := testutil.ToFloat64(metrics.InboxDomainSigning.WithLabelValues(labels[0], labels[1])) - value; delta != want {
						t.Errorf("%v increment = %v, want %v", labels, delta, want)
					}
				}
			})
		}
	}
}

func TestInboxDomainProvisionRequiresDedicatedCredential(t *testing.T) {
	api, _ := testAccountAPI(t)
	const path = "/internal/inbox/v1/domains/provision"
	body := `{"did":"did:web:owner.example","domain":"mail.example","claim_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	request := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	if got := request(strings.Repeat("w", 32)); got.Code != http.StatusNotFound {
		t.Fatalf("disabled = %d", got.Code)
	}
	api.SetInboxDomainProvisionToken(strings.Repeat("w", 32))
	if got := request(strings.Repeat("w", 32)); got.Code != http.StatusNotFound {
		t.Fatalf("missing ownership verifier = %d", got.Code)
	}
	api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return ErrInboxDomainNotAuthorized })
	if got := request(strings.Repeat("w", 32)); got.Code != http.StatusForbidden {
		t.Fatalf("unverified owner = %d", got.Code)
	}
	api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return errors.New("unavailable") })
	if got := request(strings.Repeat("w", 32)); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable ownership check = %d", got.Code)
	}
	api.SetInboxDomainProvisionAuthorizer(func(_ context.Context, did, domain, claim string) error {
		if did != "did:web:owner.example" || domain != "mail.example" || claim != strings.Repeat("a", 64) {
			return errors.New("wrong claim")
		}
		return nil
	})
	if got := request(accountsToken(api.adminToken, "comail-accounts-sending-dns-v1")); got.Code != http.StatusUnauthorized {
		t.Fatalf("read token = %d", got.Code)
	}
	if got := request(AccountsServiceToken(api.adminToken)); got.Code != http.StatusUnauthorized {
		t.Fatalf("Accounts token = %d", got.Code)
	}
	got := request(strings.Repeat("w", 32))
	if got.Code != http.StatusOK {
		t.Fatalf("write token = %d", got.Code)
	}
	var public map[string]json.RawMessage
	if err := json.Unmarshal(got.Body.Bytes(), &public); err != nil || len(public) != 5 || public["selector"] == nil || public["dkim_rsa_public"] == nil || public["dkim_ed_public"] == nil || public["dns_records"] == nil || string(public["builders_enrolled"]) != "false" {
		t.Fatalf("unexpected public response: %s, %v", got.Body, err)
	}
}

func TestInboxUsageRequiresDedicatedCredential(t *testing.T) {
	api, _ := testAccountAPI(t)
	request := func(token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/internal/inbox/v1/domains/usage", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	body := `{"did":"did:web:owner.example","domain":"mail.example","claim_id":"` + strings.Repeat("a", 64) + `","in_use":true}`
	token := strings.Repeat("w", 32)
	if got := request(token, body); got.Code != 404 {
		t.Fatalf("disabled: %d", got.Code)
	}
	api.SetInboxDomainProvisionToken(token)
	api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return nil })
	if got := request(AccountsServiceToken(api.adminToken), body); got.Code != 401 {
		t.Fatalf("wrong credential: %d", got.Code)
	}
	for range 2 {
		if got := request(token, body); got.Code != 200 {
			t.Fatalf("attach: %d %s", got.Code, got.Body)
		}
	}
	foreign := strings.Replace(body, "did:web:owner.example", "did:web:other.example", 1)
	if got := request(token, foreign); got.Code != 409 {
		t.Fatalf("foreign attach: %d", got.Code)
	}
	if got := request(token, strings.Replace(foreign, "true", "false", 1)); got.Code != 409 {
		t.Fatalf("foreign detach: %d", got.Code)
	}
	api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return ErrInboxDomainNotAuthorized })
	if got := request(token, body); got.Code != 403 {
		t.Fatalf("revoked attach: %d", got.Code)
	}
	for range 2 {
		if got := request(token, strings.Replace(body, "true", "false", 1)); got.Code != 200 {
			t.Fatalf("detach: %d %s", got.Code, got.Body)
		}
	}
}

func TestInboxProvisioningRejectsReadCredentials(t *testing.T) {
	api, _ := testAccountAPI(t)
	for _, token := range []string{api.adminToken, AccountsServiceToken(api.adminToken), BuildersAPIToken(api.adminToken), accountsToken(api.adminToken, "comail-accounts-sending-dns-v1")} {
		api.SetInboxDomainProvisionToken(token)
		api.SetInboxDomainProvisionAuthorizer(func(context.Context, string, string, string) error { return nil })
		r := httptest.NewRequest(http.MethodPost, "/internal/inbox/v1/domains/provision", strings.NewReader(`{"did":"did:web:owner.example","domain":"mail.example","claim_id":"`+strings.Repeat("a", 64)+`"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("existing credential enabled provisioning: %d", w.Code)
		}
	}
}
