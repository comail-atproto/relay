// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestResendTransport_NewValidatesInputs pins the construction-time
// contract: empty api key OR empty from address returns an error, not
// a transport with implicit defaults. We don't want a misconfigured
// process to silently send mail from a placeholder address.
func TestResendTransport_NewValidatesInputs(t *testing.T) {
	cases := []struct {
		name   string
		apiKey string
		from   string
	}{
		{"empty key", "", "hello@comail.at"},
		{"whitespace key", "   ", "hello@comail.at"},
		{"empty from", "re_test", ""},
		{"whitespace from", "re_test", "\t\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewResendTransport(c.apiKey, c.from)
			if err == nil {
				t.Errorf("NewResendTransport(%q, %q) returned nil error; want error", c.apiKey, c.from)
			}
		})
	}
}

// TestResendTransport_Send_HappyPath pins the on-wire shape against a
// captured request: Bearer header set, JSON body fields match the
// SystemMailMessage, Resend's `id` is returned to the caller. This is
// the entire contract operators rely on day-to-day.
func TestResendTransport_Send_HappyPath(t *testing.T) {
	var capturedAuth string
	var capturedPath string
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedPath = r.URL.Path
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"r_1234567890abcdef"}`))
	}))
	defer srv.Close()

	tx, err := NewResendTransport("re_test_key", "Comail <hello@comail.at>")
	if err != nil {
		t.Fatalf("NewResendTransport: %v", err)
	}
	tx.withBaseURL(srv.URL)

	id, err := tx.Send(context.Background(), SystemMailMessage{
		To:      "member@example.test",
		Subject: "Verify your comail account",
		Text:    "Hello, please click the link to verify.",
		Headers: map[string]string{
			"List-Unsubscribe":    "<mailto:unsubscribe@comail.at>",
			"X-Atmos-System-Mail": "signup_verification",
		},
		ReplyTo: "atmosphere.support@operator.example.com",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if id != "r_1234567890abcdef" {
		t.Errorf("returned id = %q, want r_1234567890abcdef", id)
	}
	if capturedAuth != "Bearer re_test_key" {
		t.Errorf("auth header = %q, want Bearer re_test_key", capturedAuth)
	}
	if capturedPath != "/emails" {
		t.Errorf("path = %q, want /emails", capturedPath)
	}

	var payload resendEmailPayload
	if err := json.Unmarshal(capturedBody, &payload); err != nil {
		t.Fatalf("unmarshal captured body: %v\nbody: %s", err, capturedBody)
	}
	if payload.From != "Comail <hello@comail.at>" {
		t.Errorf("payload.From = %q, want %q", payload.From, "Comail <hello@comail.at>")
	}
	if len(payload.To) != 1 || payload.To[0] != "member@example.test" {
		t.Errorf("payload.To = %v, want [member@example.test]", payload.To)
	}
	if payload.Subject != "Verify your comail account" {
		t.Errorf("payload.Subject = %q", payload.Subject)
	}
	if !strings.Contains(payload.Text, "please click") {
		t.Errorf("payload.Text drift: %q", payload.Text)
	}
	if payload.Headers["X-Atmos-System-Mail"] != "signup_verification" {
		t.Errorf("X-Atmos-System-Mail header lost in transit: %v", payload.Headers)
	}
	// reply_to MUST land in the top-level field, not in Headers. The
	// 2026-05-19 incident: putting Reply-To inside Headers caused
	// Resend to filter it out, so replies routed to the From: domain
	// (hello@comail.at — no apex MX) and bounced.
	if payload.ReplyTo != "atmosphere.support@operator.example.com" {
		t.Errorf("payload.ReplyTo = %q, want %q", payload.ReplyTo, "atmosphere.support@operator.example.com")
	}
	if _, replyInHeaders := payload.Headers["Reply-To"]; replyInHeaders {
		t.Errorf("Reply-To leaked into payload.Headers map; should be top-level reply_to only. Headers: %v", payload.Headers)
	}
	// Raw JSON assertion: the field name MUST be `reply_to`
	// (snake_case) so it matches Resend's API contract. A rename to
	// `replyTo` would silently break the integration.
	if !strings.Contains(string(capturedBody), `"reply_to":"atmosphere.support@operator.example.com"`) {
		t.Errorf("captured JSON body missing reply_to field; payload: %s", capturedBody)
	}
}

// TestResendTransport_Send_4xxReturnsError pins error surfacing when
// Resend rejects the request — 'Domain not verified' is the most
// common 4xx on a fresh setup and the operator MUST see Resend's
// message verbatim in the relay log line, not a generic "send failed".
func TestResendTransport_Send_4xxReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"statusCode":403,"name":"validation_error","message":"The comail.at domain is not verified. Please add and verify your domain on https://resend.com/domains"}`))
	}))
	defer srv.Close()

	tx, _ := NewResendTransport("re_test", "Comail <hello@comail.at>")
	tx.withBaseURL(srv.URL)

	_, err := tx.Send(context.Background(), SystemMailMessage{
		To: "test@example.test", Subject: "x", Text: "y",
	})
	if err == nil {
		t.Fatal("expected error on 403; got nil")
	}
	if !strings.Contains(err.Error(), "domain is not verified") {
		t.Errorf("error should surface Resend's message; got: %v", err)
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("error should include status code; got: %v", err)
	}
}

// TestResendTransport_Send_5xxReturnsError pins that a transient
// Resend outage surfaces as an error (not a silent success). Future
// follow-up could add retry/backoff; for now the caller logs and
// continues — the user-visible signup flow has already responded.
func TestResendTransport_Send_5xxReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"statusCode":502,"name":"upstream_error","message":"Bad gateway"}`))
	}))
	defer srv.Close()

	tx, _ := NewResendTransport("re_test", "Comail <hello@comail.at>")
	tx.withBaseURL(srv.URL)

	_, err := tx.Send(context.Background(), SystemMailMessage{
		To: "test@example.test", Subject: "x", Text: "y",
	})
	if err == nil {
		t.Fatal("expected error on 502; got nil")
	}
}

// TestResendTransport_Send_NetworkErrorReturnsError pins context-
// aware failure: a canceled context (e.g. the parent admin handler's
// 30s opMailDeliveryTimeout fired) must surface as an error, not
// hang the goroutine.
func TestResendTransport_Send_NetworkErrorReturnsError(t *testing.T) {
	// Server that hangs forever. Caller's canceled context is what
	// terminates the send.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	tx, _ := NewResendTransport("re_test", "Comail <hello@comail.at>")
	tx.withBaseURL(srv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // fire immediately so the request errors on context.Canceled

	_, err := tx.Send(ctx, SystemMailMessage{
		To: "test@example.test", Subject: "x", Text: "y",
	})
	if err == nil {
		t.Fatal("expected error on canceled context; got nil")
	}
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("expected context.Canceled in chain; got: %v", err)
	}
}

// TestResendTransport_Send_RequiresRecipientAndBody pins input
// validation at the transport layer — even if a misbehaved caller
// hands a zero-valued message, the transport refuses to call Resend
// (which would 400 anyway, but we avoid the round-trip).
func TestResendTransport_Send_RequiresRecipientAndBody(t *testing.T) {
	tx, _ := NewResendTransport("re_test", "Comail <hello@comail.at>")
	tx.withBaseURL("http://should-never-be-called")

	cases := []SystemMailMessage{
		{To: "", Subject: "x", Text: "y"},               // missing recipient
		{To: "a@b.c", Subject: "", Text: "y"},           // missing subject
		{To: "a@b.c", Subject: "x", Text: "", HTML: ""}, // missing body
		{To: "   ", Subject: "x", Text: "y"},            // whitespace recipient
	}
	for i, msg := range cases {
		_, err := tx.Send(context.Background(), msg)
		if err == nil {
			t.Errorf("case %d: Send should error on invalid input %+v", i, msg)
		}
	}
}

// TestResendTransport_Name pins the metrics/log label so future
// metric panels keyed on "resend" don't silently break.
func TestResendTransport_Name(t *testing.T) {
	tx, _ := NewResendTransport("re_test", "Comail <hello@comail.at>")
	if tx.Name() != "resend" {
		t.Errorf("Name() = %q, want resend", tx.Name())
	}
}
