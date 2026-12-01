// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/emersion/go-msgauth/dkim"
)

func TestSendAPIs_SenderDisplayNames(t *testing.T) {
	for _, api := range []string{"HTTP", "XRPC"} {
		t.Run(api, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			spool := relay.NewSpool(t.TempDir())
			rig.h.queue.SetSpool(spool)
			send := func(body string, i int) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				rig.h.HandleSendAPI(rec, authedRequest(rig, body))
				return rec
			}
			if api == "XRPC" {
				priv := rig.withServiceAuth(t)
				grantApp(t, rig)
				send = func(body string, i int) *httptest.ResponseRecorder {
					token := mintXRPCToken(t, priv, xrpcClaims(fmt.Sprintf("sender-name-%d", i)))
					rec := httptest.NewRecorder()
					rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))
					return rec
				}
			}

			member, err := rig.h.Lookup(t.Context(), rig.did)
			if err != nil {
				t.Fatal(err)
			}
			keysByDomain := map[string]*relay.DKIMKeys{
				rig.domain:                   member.Domains[0].DKIMKeys,
				rig.h.cfg.OperatorDKIMDomain: rig.h.operatorKeys,
			}
			lookupTXT := func(query string) ([]string, error) {
				for domain, keys := range keysByDomain {
					if query == keys.RSASelectorName()+"._domainkey."+domain {
						return []string{keys.RSADNSRecord()}, nil
					}
					if query == keys.EdSelectorName()+"._domainkey."+domain {
						return []string{keys.EdDNSRecord()}, nil
					}
				}
				return nil, fmt.Errorf("unexpected DKIM lookup: %s", query)
			}
			address := "alice@" + rig.domain
			cases := []struct{ from, name string }{
				{address, ""},
				{"<" + address + ">", ""},
				{"Synthetic Sender <" + address + ">", "Synthetic Sender"},
				{`"Sender, Synthetic" <` + address + ">", "Sender, Synthetic"},
				{"Élodie 日本語 <" + address + ">", "Élodie 日本語"},
				{"=?utf-8?q?=C3=89lodie?= <" + address + ">", "Élodie"},
			}
			wantNames := make(map[int64]string)
			for i, tc := range cases {
				body, err := json.Marshal(sendRequest{From: tc.from, To: json.RawMessage(`"bob@example.test"`), Subject: "hello", Text: "world"})
				if err != nil {
					t.Fatal(err)
				}
				rec := send(string(body), i)
				if rec.Code != http.StatusOK {
					t.Fatalf("from %q: status %d, body %s", tc.from, rec.Code, rec.Body.String())
				}
				var result sendResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if len(result.Accepted) != 1 || len(result.Rejected) != 0 {
					t.Fatalf("unexpected send result: %+v", result)
				}
				id := result.Accepted[0].MessageID
				wantNames[id] = tc.name
				message, err := rig.store.GetMessage(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if message == nil || message.FromAddr != address {
					t.Fatalf("message must record bare sender %q: %+v", address, message)
				}
			}
			entries, err := spool.LoadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(cases) {
				t.Fatalf("queued %d messages, want %d", len(entries), len(cases))
			}
			for _, entry := range entries {
				message, err := mail.ReadMessage(bytes.NewReader(entry.Data))
				if err != nil {
					t.Fatal(err)
				}
				from, err := message.Header.AddressList("From")
				if err != nil || len(from) != 1 {
					t.Fatalf("invalid queued From header: %v, %v", from, err)
				}
				if from[0].Address != address || from[0].Name != wantNames[entry.ID] {
					t.Errorf("queued From = %+v, want %q <%s>", from[0], wantNames[entry.ID], address)
				}
				for _, r := range message.Header.Get("From") {
					if r > 127 {
						t.Errorf("From header contains unencoded Unicode: %q", message.Header.Get("From"))
						break
					}
				}
				verifications, err := dkim.VerifyWithOptions(bytes.NewReader(entry.Data), &dkim.VerifyOptions{LookupTXT: lookupTXT})
				if err != nil || len(verifications) != 4 {
					t.Fatalf("expected four DKIM signatures: %d, %v", len(verifications), err)
				}
				for _, verification := range verifications {
					if verification.Err != nil {
						t.Errorf("DKIM verification for %s: %v", verification.Domain, verification.Err)
					}
				}
				if entry.SenderDomain != rig.domain {
					t.Errorf("queued sender domain = %q, want %q", entry.SenderDomain, rig.domain)
				}
				if strings.ContainsAny(entry.From, "<>\" \r\n") {
					t.Errorf("envelope sender is not a bare address: %q", entry.From)
				}
			}
		})
	}
}

func TestSendAPIs_InvalidSender(t *testing.T) {
	for _, api := range []string{"HTTP", "XRPC"} {
		t.Run(api, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			send := func(body string, i int) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				rig.h.HandleSendAPI(rec, authedRequest(rig, body))
				return rec
			}
			if api == "XRPC" {
				priv := rig.withServiceAuth(t)
				grantApp(t, rig)
				send = func(body string, i int) *httptest.ResponseRecorder {
					token := mintXRPCToken(t, priv, xrpcClaims(fmt.Sprintf("invalid-sender-%d", i)))
					rec := httptest.NewRecorder()
					rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))
					return rec
				}
			}
			address := "alice@" + rig.domain
			cases := []struct {
				name, from string
				status     int
			}{
				{"malformed", "Alice <" + address, http.StatusBadRequest},
				{"no mailbox", "Alice", http.StatusBadRequest},
				{"multiple mailboxes", address + ", bob@evil.test", http.StatusBadRequest},
				{"CRLF", "Alice\r\nBcc: victim@evil.test <" + address + ">", http.StatusBadRequest},
				{"control", "Alice\x00 <" + address + ">", http.StatusBadRequest},
				{"overlong encoded name", strings.Repeat("é", 400) + " <" + address + ">", http.StatusBadRequest},
				{"encoded newline", "=?utf-8?q?Alice=0D=0ABcc=3A_victim?= <" + address + ">", http.StatusBadRequest},
				{"unowned domain in mailbox", `"` + address + `" <bob@evil.test>`, http.StatusForbidden},
			}
			for i, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					body, err := json.Marshal(sendRequest{From: tc.from, To: json.RawMessage(`"bob@example.test"`), Subject: "hello", Text: "world"})
					if err != nil {
						t.Fatal(err)
					}
					rec := send(string(body), i)
					if rec.Code != tc.status {
						t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
					}
					if api == "HTTP" {
						want := "INVALID_REQUEST"
						if tc.status == http.StatusForbidden {
							want = "DOMAIN_MISMATCH"
						}
						if got := decodeError(rec.Body.Bytes()).Code; got != want {
							t.Errorf("error %q, want %q", got, want)
						}
					} else {
						want := "InvalidRequest"
						if tc.status == http.StatusForbidden {
							want = "GrantRequired"
						}
						if got, _ := decodeXRPCError(t, rec.Body.Bytes()); got != want {
							t.Errorf("error %q, want %q", got, want)
						}
					}
					if rig.h.queue.Depth() != 0 {
						t.Fatal("rejected sender must not queue a message")
					}
				})
			}
		})
	}
}

func TestSendAPI_DisplayNameCannotBypassKeyScope(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const sibling = "sibling.example.test"
	addOwnedDomain(t, rig, sibling, "atmos20260202")
	body, err := json.Marshal(sendRequest{From: `"alice@` + rig.domain + `" <alice@` + sibling + ">", To: json.RawMessage(`"bob@example.test"`), Subject: "hello", Text: "world"})
	if err != nil {
		t.Fatal(err)
	}
	rec := sendWithKey(rig, rig.apiKey, string(body))
	if rec.Code != http.StatusForbidden || decodeError(rec.Body.Bytes()).Code != "SCOPE_FORBIDDEN" {
		t.Fatalf("display name bypassed key scope: status %d, %s", rec.Code, rec.Body.String())
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatal("out-of-scope sender must not queue a message")
	}
}

func TestBuildRFC5322_InvalidSender(t *testing.T) {
	for _, from := range []string{
		"Alice <alice@example.test",
		strings.Repeat("é", 400) + " <alice@example.test>",
		"alice@example.test, bob@example.test",
		"Alice\r\nBcc: victim@evil.test <alice@example.test>",
		"=?utf-8?q?Alice=0D=0ABcc=3A_victim?= <alice@example.test>",
	} {
		t.Run(from, func(t *testing.T) {
			_, err := buildRFC5322(sendRequest{From: from, To: json.RawMessage(`"bob@example.test"`), Subject: "hello", Text: "world"}, "example.test")
			if err == nil {
				t.Fatal("invalid sender must not produce a message")
			}
		})
	}
}
