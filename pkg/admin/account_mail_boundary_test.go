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
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestHTTPWarmupRejectsDomainSelection(t *testing.T) {
	api, _ := testAccountAPI(t)
	api.SetWarmupSender(relay.NewWarmupSender(relay.WarmupConfig{
		SeedAddresses: []string{"seed@example.test"},
		MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
			t.Fatal("request with a domain reached the warmup sender")
			return nil, nil
		},
	}))
	for _, domain := range []string{"secondary.example.test", "", "%"} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, authedRequest(http.MethodPost, "/admin/warmup?did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa&domain="+domain, nil))
		if w.Code != http.StatusBadRequest {
			t.Errorf("domain=%q: status=%d, want 400", domain, w.Code)
		}
	}
}

func TestTestSendRejectsInvalidAddressBeforeSender(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:mail-owner"
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	api.SetWarmupSender(relay.NewWarmupSender(relay.WarmupConfig{MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
		calls++
		return nil, errors.New("private downstream detail")
	}}))
	for _, recipient := range []string{"bad", "a@example.test\r\nBcc: b@example.test", "a@example.test\nb", "a@example.test, b@example.test"} {
		body, _ := json.Marshal(map[string]string{"domain": "owner.test", "recipient": recipient})
		w := httptest.NewRecorder()
		api.ServeHTTP(w, authedRequest("POST", "/admin/account/member/"+did+"/test-send", body))
		if w.Code != http.StatusBadRequest {
			t.Errorf("recipient=%q status=%d", recipient, w.Code)
		}
	}
	if calls != 0 {
		t.Errorf("sender called %d times for invalid addresses", calls)
	}
	body := []byte(`{"domain":"owner.test","recipient":"owner@example.test"}`)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest("POST", "/admin/account/member/"+did+"/test-send", body))
	if w.Code != 500 || strings.Contains(w.Body.String(), "private downstream") {
		t.Errorf("leaked internal error: %d %s", w.Code, w.Body)
	}
}

func TestTestSendBudgetIsPerMember(t *testing.T) {
	api, store := testAccountAPI(t)
	for _, did := range []string{"did:plc:owner", "did:plc:other"} {
		if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	api.SetWarmupSender(relay.NewWarmupSender(relay.WarmupConfig{MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
		calls++
		return nil, errors.New("sender unavailable")
	}}))
	now := time.Now()
	api.testSendLimiter = newRateLimiter(5, time.Hour, func() time.Time { return now })
	send := func(did, domain string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"domain": domain, "recipient": "Owner <owner@example.test>"})
		w := httptest.NewRecorder()
		api.ServeHTTP(w, authedRequest("POST", "/admin/account/member/"+did+"/test-send", body))
		return w
	}
	for i := 0; i < 5; i++ {
		if w := send("did:plc:owner", "owner.test"); w.Code != 500 {
			t.Fatalf("attempt%d: %d", i, w.Code)
		}
	}
	if w := send("did:plc:owner", "second.test"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("exhausted budget: %d %s", w.Code, w.Body)
	}
	if calls != 5 {
		t.Fatalf("limited request reached sender: calls=%d", calls)
	}
	if w := send("did:plc:other", "other.test"); w.Code != 500 {
		t.Fatalf("other member budget: %d", w.Code)
	}
	now = now.Add(time.Hour + time.Second)
	if w := send("did:plc:owner", "owner.test"); w.Code != 500 {
		t.Fatalf("expired budget: %d", w.Code)
	}
}
