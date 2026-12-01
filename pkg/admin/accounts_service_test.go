// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestAccountsServiceMailRequiresSeparateIdentity(t *testing.T) {
	api, _ := testAccountAPI(t)
	mac := hmac.New(sha256.New, []byte(api.adminToken))
	mac.Write([]byte("comail-accounts-service-v1"))
	service := hex.EncodeToString(mac.Sum(nil))
	for _, token := range []string{"", api.adminToken, "scoped", service} {
		r := httptest.NewRequest(http.MethodPost, "/internal/accounts/v1/messages", strings.NewReader(`{"id":"`+strings.Repeat("a", 64)+`","to":"owner@example.test","subject":"From Accounts","text":"ordinary message"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if token != service && w.Code != http.StatusUnauthorized {
			t.Errorf("wrong identity accepted: status %d", w.Code)
		}
		if token == service && w.Code != http.StatusServiceUnavailable {
			t.Errorf("dedicated identity not routed to encrypted queue: %d", w.Code)
		}
	}
}

func TestAccountsServiceAcceptsOrdinaryMailAndExactProjection(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, []byte(strings.Repeat("k", 32)))
	api := NewComplete(store, "test-admin-token", "example.test", nil, nil)
	send := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+AccountsServiceToken("test-admin-token"))
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}

	contact := struct {
		DID, Handle, Email, Operation, Previous, MessageHash string
		Signup                                               bool
	}{DID: "did:plc:owner", Handle: "owner.example.test", Email: "owner@example.test", Operation: strings.Repeat("a", 64), Signup: true}
	fingerprint := sha256.Sum256([]byte("Caller subject\x00Caller message"))
	contact.MessageHash = hex.EncodeToString(fingerprint[:])
	if err := relaystoretest.StageContact(t.Context(), store, contact.DID, contact.Email, contact.Operation, contact.MessageHash); err != nil {
		t.Fatal(err)
	}
	message := `{"did":"did:plc:owner","id":"` + contact.Operation + `","to":"owner@example.test","subject":"Caller subject","text":"Caller message"}`
	for i := 0; i < 2; i++ {
		if w := send("/internal/accounts/v1/messages", message); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"accepted":true}` {
			t.Fatalf("message acknowledgment: %d", w.Code)
		}
	}
	for _, body := range []string{`{"id":"a","id":"b"}`, message + ` {}`, strings.Replace(message, `"text":`, `"private":true,"text":`, 1), strings.Repeat("x", 65537)} {
		if w := send("/internal/accounts/v1/messages", body); w.Code != 400 {
			t.Fatalf("ambiguous input accepted: %d", w.Code)
		}
	}
	rows, err := store.ClaimPendingNotifications(t.Context(), time.Now().Unix(), 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("queue duplicated or dropped service message", err)
	}
	ordinary, err := store.AccountsMessage(rows[0])
	if err != nil || ordinary.Subject != "Caller subject" || ordinary.Text != "Caller message" {
		t.Fatal("Relay changed caller content", err)
	}
	if w := send("/internal/accounts/v1/contact-complete", "{}"); w.Code != http.StatusNotFound {
		t.Fatalf("removed contact endpoint returned %d", w.Code)
	}

}

func TestAccountsServiceMailRejectsChangedContentAndReportsQuota(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, []byte(strings.Repeat("k", 32)))
	api := NewComplete(store, "test-admin-token", "example.test", nil, nil)
	const subject, text = "Verify your comail account", "Fixed content authored in Accounts"
	hash := sha256.Sum256([]byte(subject + "\x00" + text))
	send := func(m relaystore.AccountsMessage) int {
		data, _ := json.Marshal(m)
		r := httptest.NewRequest(http.MethodPost, "/internal/accounts/v1/messages", strings.NewReader(string(data)))
		r.Header.Set("Authorization", "Bearer "+AccountsServiceToken("test-admin-token"))
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	var previous string
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("%064x", i)
		c := struct {
			DID, Handle, Email, Operation, Previous, MessageHash string
			Signup                                               bool
		}{DID: "did:plc:owner", Handle: "owner.example.test", Email: "owner@example.test", Operation: id, Previous: previous, Signup: true, MessageHash: hex.EncodeToString(hash[:])}
		if err := relaystoretest.StageContact(t.Context(), store, c.DID, c.Email, c.Operation, c.MessageHash); err != nil {
			t.Fatal(err)
		}
		m := relaystore.AccountsMessage{ID: id, DID: c.DID, To: c.Email, Subject: subject, Text: text}
		forged := m
		forged.Text = "Attacker content"
		if send(forged) != http.StatusConflict {
			t.Fatal("changed content accepted")
		}
		want := http.StatusOK
		if i == 6 {
			want = http.StatusTooManyRequests
		}
		if got := send(m); got != want {
			t.Fatalf("quota acknowledgment %d want %d", got, want)
		}
		previous = id
	}
}
