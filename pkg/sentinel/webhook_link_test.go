// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestWebhookSender_LinkField_DIDPlc(t *testing.T) {
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	const reviewBase = "https://admin.example.com"
	const did = "did:plc:linktestaaaaaaaaaaaaaa"

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, reviewBase)
	alert := relaystore.SentinelAlert{
		ID:        10,
		MemberDID: did,
		AlertTier: TierYellow,
		RuleName:  "volume_spike",
		CreatedAt: time.Now().UTC(),
	}
	if err := sender.Send(context.Background(), alert); err != nil {
		t.Fatalf("Send: %v", err)
	}
	p := h.last.Load()
	if p == nil {
		t.Fatal("no payload captured")
	}

	wantEscaped := strings.ReplaceAll(did, ":", "%3A")
	wantLink := reviewBase + "/ui/member/" + wantEscaped
	if p.Link != wantLink {
		t.Errorf("Link=%q, want %q", p.Link, wantLink)
	}
}

func TestWebhookSender_LinkField_DIDWeb(t *testing.T) {
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	const reviewBase = "https://admin.example.com"
	const did = "did:web:example.com"

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, reviewBase)
	alert := relaystore.SentinelAlert{
		ID:        11,
		MemberDID: did,
		AlertTier: TierOrange,
		RuleName:  "bounce_surge",
		CreatedAt: time.Now().UTC(),
	}
	if err := sender.Send(context.Background(), alert); err != nil {
		t.Fatalf("Send: %v", err)
	}
	p := h.last.Load()
	if p == nil {
		t.Fatal("no payload captured")
	}

	wantEscaped := strings.ReplaceAll(did, ":", "%3A")
	wantLink := reviewBase + "/ui/member/" + wantEscaped
	if p.Link != wantLink {
		t.Errorf("Link=%q, want %q", p.Link, wantLink)
	}
}

func TestWebhookSender_LinkField_EmptyBaseURL(t *testing.T) {
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, "")
	alert := relaystore.SentinelAlert{
		ID:        12,
		MemberDID: "did:plc:nobase",
		AlertTier: TierYellow,
		RuleName:  "test_rule",
		CreatedAt: time.Now().UTC(),
	}
	if err := sender.Send(context.Background(), alert); err != nil {
		t.Fatalf("Send: %v", err)
	}
	p := h.last.Load()
	if p == nil {
		t.Fatal("no payload captured")
	}
	if p.Link != "" {
		t.Errorf("Link=%q, want empty when reviewBaseURL is empty", p.Link)
	}
}

func TestWebhookSender_LinkFieldInJSON_DIDColonEncoded(t *testing.T) {
	var rawBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const reviewBase = "https://admin.example.com"
	const did = "did:plc:jsontest111111111111aa"

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, reviewBase)
	err := sender.Send(context.Background(), relaystore.SentinelAlert{
		ID:        13,
		MemberDID: did,
		AlertTier: TierRed,
		RuleName:  "bounce_surge",
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}

	var p WebhookPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	wantLink := reviewBase + "/ui/member/" + strings.ReplaceAll(did, ":", "%3A")
	if p.Link != wantLink {
		t.Errorf("JSON-deserialized Link=%q, want %q", p.Link, wantLink)
	}
	if strings.Contains(p.Link, "did:plc:") {
		t.Errorf("link must not contain unescaped colons: %q", p.Link)
	}
}
