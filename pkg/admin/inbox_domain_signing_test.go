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
)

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
	if err := json.Unmarshal(got.Body.Bytes(), &public); err != nil || len(public) != 4 || public["selector"] == nil || public["dkim_rsa_public"] == nil || public["dkim_ed_public"] == nil || public["dns_records"] == nil {
		t.Fatalf("unexpected public response: %s, %v", got.Body, err)
	}
}
