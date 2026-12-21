// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestAccountsSendingDNS(t *testing.T) {
	api, store := testAccountAPI(t)
	const owner = "did:web:owner.example"
	const domain = "mail.example"
	const path = "/internal/accounts/v1/domains/sending-dns"
	api.SetPrevAdminToken("previous-admin")
	api.SetConsoleDomainDependencies(ConsoleDomainDependencies{RelayPublicIP: "192.0.2.10"})
	token := func(secret string) string {
		h := hmac.New(sha256.New, []byte(secret))
		h.Write([]byte("comail-accounts-sending-dns-v1"))
		return hex.EncodeToString(h.Sum(nil))
	}
	body := `{"did":"did:web:owner.example","domain":"mail.example"}`
	request := func(method, route, credential, input string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, route, strings.NewReader(input))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s = %d (%s), want %d and no-store", method, route, w.Code, w.Body.String(), want)
		}
		return strings.TrimSpace(w.Body.String())
	}

	readToken := token(api.adminToken)
	for _, denied := range []string{"", api.adminToken, AccountsServiceToken(api.adminToken), BuildersAPIToken(api.adminToken)} {
		request("POST", path, denied, body, 401)
	}
	request("POST", "/internal/accounts/v1/domains/provision", readToken, body, 401)
	request("GET", path, readToken, body, 405)
	for _, invalid := range []string{`{"domain":"mail.example"}`, `{"did":"did:web:a","domain":"mail.example/path"}`, `{"did":"did:web:a","domain":"a.example","domain":"b.example"}`} {
		request("POST", path, readToken, invalid, 400)
	}

	pending := request("POST", path, token("previous-admin"), body, 200)
	if pending != `{"domain":"mail.example","status":"pending"}` {
		t.Fatalf("missing domain: %s", pending)
	}
	api.SetPrevAdminToken("")
	request("POST", path, token("previous-admin"), body, 401)
	if md, err := store.GetMemberDomain(t.Context(), domain); md != nil || err != nil {
		t.Fatal("lookup provisioned missing domain", err)
	}

	keys, err := relay.GenerateDKIMKeys("Current")
	if err != nil {
		t.Fatal(err)
	}
	rsa, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}
	seedAliasMember(t, store, owner, "broken.example")
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{DID: owner, Domain: domain, DKIMSelector: keys.Selector, DKIMRSAPriv: rsa, DKIMEdPriv: ed, APIKeyHash: []byte("private-hash"), ContactEmail: "report@example.test"}); err != nil {
		t.Fatal(err)
	}
	foreign := strings.Replace(body, owner, "did:web:other.example", 1)
	if got := request("POST", path, readToken, foreign, 200); got != pending {
		t.Fatal("response disclosed foreign ownership")
	}
	request("POST", path, readToken, strings.Replace(body, domain, "broken.example", 1), 503)

	type record struct{ Kind, Name, Value string }
	var result struct {
		Domain, Status string
		Records        []record
	}
	reader := json.NewDecoder(strings.NewReader(request("POST", path, readToken, body, 200)))
	reader.DisallowUnknownFields()
	if err := reader.Decode(&result); err != nil {
		t.Fatalf("unexpected fields: %v", err)
	}
	want := []record{
		{"spf", domain, "v=spf1 ip4:192.0.2.10 -all"},
		{"dkim", "currentr._domainkey.mail.example", keys.RSADNSRecord()},
		{"dkim", "currente._domainkey.mail.example", keys.EdDNSRecord()},
		{"dmarc", "_dmarc.mail.example", "v=DMARC1; p=reject; adkim=r; aspf=r; rua=mailto:report@example.test,mailto:postmaster@atmos.email"},
	}
	if result.Domain != domain || result.Status != "available" || !reflect.DeepEqual(result.Records, want) {
		t.Fatal("response differs from the domain's public signing keys and sender policy")
	}
	for _, ip := range []string{"", "not-an-ip", "2001:db8::1"} {
		api.SetConsoleDomainDependencies(ConsoleDomainDependencies{RelayPublicIP: ip})
		request("POST", path, readToken, body, 503)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	request("POST", path, readToken, body, http.StatusServiceUnavailable)
}
