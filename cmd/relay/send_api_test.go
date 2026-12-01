// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// failingReader returns errFailingReader on every Read so tests can
// exercise the RNG-failure branch of crypto/rand-dependent code paths.
type failingReader struct{}

var errFailingReader = errors.New("forced rand failure")

func (failingReader) Read(p []byte) (int, error) { return 0, errFailingReader }

// TestDummyHash_FailsClosed asserts that computeSendAPIDummyHash returns
// an error when its random source fails, instead of silently producing
// a degraded dummy hash. The /v1/send endpoint uses this hash to burn
// bcrypt-shaped CPU on the DID-not-found branch so timing matches the
// "found, wrong key" branch — a silently degraded hash (zero bytes
// from a failed rand.Read) would still verify-compare in constant time,
// but bypassing the error means we'd never know if the RNG was broken
// at startup, masking a class of OS-level entropy failures.
//
// HC-3: fail closed on crypto/rand error at startup.
func TestDummyHash_FailsClosed(t *testing.T) {
	_, err := computeSendAPIDummyHash(failingReader{})
	if err == nil {
		t.Fatal("expected error when rand source fails, got nil")
	}
	if !errors.Is(err, errFailingReader) {
		t.Errorf("expected wrapped errFailingReader, got %v", err)
	}
}

// TestDummyHash_SucceedsWithRealRand confirms the normal happy path:
// when the rand source is a working io.Reader (e.g. crypto/rand.Reader
// in production), computeSendAPIDummyHash returns a non-empty hash and
// no error. This pins behavior so a future refactor that breaks the
// success path is caught alongside the failure path.
func TestDummyHash_SucceedsWithRealRand(t *testing.T) {
	// Use a deterministic non-zero reader so the test is hermetic.
	h, err := computeSendAPIDummyHash(strings.NewReader(strings.Repeat("a", 64)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(h) == 0 {
		t.Fatal("expected non-empty hash")
	}
}

// Ensure the io import is exercised even if the file is later edited.
var _ io.Reader = failingReader{}

func TestParseSendTo_String(t *testing.T) {
	raw := json.RawMessage(`"alice@example.com"`)
	got, err := parseSendTo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "alice@example.com" {
		t.Fatalf("expected [alice@example.com], got %v", got)
	}
}

func TestParseSendTo_Array(t *testing.T) {
	raw := json.RawMessage(`["alice@example.com", "bob@example.com"]`)
	got, err := parseSendTo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 recipients, got %d", len(got))
	}
}

func TestParseSendTo_EmptyString(t *testing.T) {
	raw := json.RawMessage(`""`)
	_, err := parseSendTo(raw)
	if err == nil {
		t.Fatal("expected error for empty string")
	}
}

func TestParseSendTo_InvalidType(t *testing.T) {
	raw := json.RawMessage(`123`)
	_, err := parseSendTo(raw)
	if err == nil {
		t.Fatal("expected error for invalid type")
	}
}

func TestBuildRFC5322_TextOnly(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "You have an RSVP",
		Text:    "Someone RSVP'd to your event!",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "From: noreply@atmo.rsvp") {
		t.Error("missing From header")
	}
	if !strings.Contains(msg, "Subject: You have an RSVP") {
		t.Error("missing Subject header")
	}
	if !strings.Contains(msg, "Content-Type: text/plain; charset=utf-8") {
		t.Error("missing Content-Type")
	}
	if !strings.Contains(msg, "Message-ID: <") {
		t.Error("missing Message-ID")
	}
}

func TestBuildRFC5322_HTMLOnly(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "Event Update",
		HTML:    "<h1>Hello</h1>",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "Content-Type: text/html; charset=utf-8") {
		t.Error("missing html Content-Type")
	}
}

func TestBuildRFC5322_Multipart(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "Event Update",
		Text:    "Hello plain",
		HTML:    "<h1>Hello</h1>",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "multipart/alternative") {
		t.Error("missing multipart content-type")
	}
	if !strings.Contains(msg, "text/plain") {
		t.Error("missing text/plain part")
	}
	if !strings.Contains(msg, "text/html") {
		t.Error("missing text/html part")
	}
}

func TestBuildRFC5322_WithCategory(t *testing.T) {
	req := sendRequest{
		From:     "noreply@atmo.rsvp",
		To:       json.RawMessage(`"alice@example.com"`),
		Subject:  "Login Link",
		Text:     "Click here to log in",
		Category: "login-link",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "X-Atmos-Category: login-link") {
		t.Error("missing X-Atmos-Category header")
	}
}

func TestBuildRFC5322_WithReplyTo(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "Event",
		Text:    "body",
		ReplyTo: "organizer@example.com",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "Reply-To: organizer@example.com") {
		t.Error("missing Reply-To header")
	}
}

func TestBuildRFC5322_CRLFLineEndings(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "Test",
		Text:    "Hello",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	// Every line should end with \r\n, no bare \n
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			continue
		}
		if !strings.HasSuffix(line, "\r") {
			t.Errorf("line %d has bare LF: %q", i+1, line)
		}
	}
}

func TestQpEncodeLine_ASCII(t *testing.T) {
	got := qpEncodeLine("Hello, world!")
	if got != "Hello, world!" {
		t.Errorf("expected plain pass-through, got %q", got)
	}
}

func TestQpEncodeLine_Equals(t *testing.T) {
	got := qpEncodeLine("a=b")
	if got != "a=3Db" {
		t.Errorf("expected a=3Db, got %q", got)
	}
}

func TestQpEncodeLine_NonASCII(t *testing.T) {
	got := qpEncodeLine("café")
	if !strings.Contains(got, "=C3=A9") {
		t.Errorf("expected encoded é (=C3=A9) in %q", got)
	}
}

func TestQpEncodeLine_LongLine(t *testing.T) {
	long := strings.Repeat("a", 100)
	got := qpEncodeLine(long)
	// Should contain a soft line break
	if !strings.Contains(got, "=\r\n") {
		t.Error("expected soft line break for long line")
	}
}

func TestContainsCRLF(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"normal subject", false},
		{"has\nnewline", true},
		{"has\r\nCRLF", true},
		{"has\rCR", true},
		{"", false},
		{"Subject: injected\r\nBcc: evil@attacker.com", true},
	}
	for _, tc := range cases {
		if got := containsCRLF(tc.in); got != tc.want {
			t.Errorf("containsCRLF(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// In staging mode the relay must refuse to accept any /v1/send POST
// before doing any work — no auth, no body parsing, no DKIM, no queue
// touch. The contract is a 503 with a stable plain-text body so
// operators verifying the staging deploy can grep for it.
func TestSendAPI_StagingModeReturns503(t *testing.T) {
	withStagingProbe(t, true, true)
	h := &submissionHandler{
		cfg: &RelayConfig{Environment: EnvironmentStaging},
	}

	body := strings.NewReader(`{"from":"x@example.test","to":"y@example.test","subject":"s","text":"t"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/send?did=did:plc:test", body)
	req.Header.Set("Authorization", "Bearer fake")
	rec := httptest.NewRecorder()

	h.HandleSendAPI(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "staging: mail delivery disabled") {
		t.Errorf("expected staging body marker, got %q", rec.Body.String())
	}
}

// Non-POST methods must short-circuit before the staging guard so that
// /v1/send still advertises Allow: POST in staging — operators
// curl-probing the route deserve a clear 405 rather than a 503 that
// looks identical to "feature off".
func TestSendAPI_StagingModeStillRejectsNonPOST(t *testing.T) {
	h := &submissionHandler{
		cfg: &RelayConfig{Environment: EnvironmentStaging},
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/send", nil)
	rec := httptest.NewRecorder()
	h.HandleSendAPI(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rec.Code)
	}
}

func TestParseSendTo_RejectsNewlines(t *testing.T) {
	raw := json.RawMessage(`"alice@example.com\r\nBcc: evil@attacker.com"`)
	got, err := parseSendTo(raw)
	if err != nil {
		t.Fatal(err)
	}
	// parseSendTo itself doesn't reject — the handler does via containsCRLF.
	// Verify the string passes through so the handler check catches it.
	if len(got) != 1 {
		t.Fatalf("expected 1 recipient, got %d", len(got))
	}
	if !containsCRLF(got[0]) {
		t.Error("expected recipient to contain CRLF for handler-level rejection")
	}
}

// TestParseSendTo_MalformedJSONReturnsError pins the #595 acceptance criterion:
// malformed JSON in the To field must return an error (and the handler maps
// that to 400 INVALID_REQUEST). The old parseRecipients silently swallowed
// json.Unmarshal errors when parsing as []string, producing an empty list
// and queuing a message for nobody. After consolidating onto parseSendTo,
// every code path that parses req.To must surface the parse error.
func TestParseSendTo_MalformedJSONReturnsError(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"unclosed array", `["alice@example.com"`},
		{"trailing comma object", `{"foo":}`},
		{"naked number array elements with bad bracket", `[1,2,3`},
		{"garbage", `not json at all`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseSendTo(json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("expected error for malformed JSON %q, got nil", tc.raw)
			}
		})
	}
}

// TestBuildRFC5322_ToHeader_SingleString verifies that a single-string To
// field produces a correct "To:" header. This was previously handled by
// parseRecipients; after consolidation it must still work via parseSendTo.
func TestBuildRFC5322_ToHeader_SingleString(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`"alice@example.com"`),
		Subject: "Hi",
		Text:    "body",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "To: alice@example.com\r\n") {
		t.Errorf("expected To header with single recipient, got:\n%s", msg)
	}
}

// TestBuildRFC5322_ToHeader_Array verifies that an array To field produces
// a comma-joined "To:" header. Parity check with the legacy parseRecipients
// branch that handled []string.
func TestBuildRFC5322_ToHeader_Array(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`["alice@example.com","bob@example.com"]`),
		Subject: "Hi",
		Text:    "body",
	}
	data, err := buildRFC5322(req, "atmo.rsvp")
	if err != nil {
		t.Fatal(err)
	}
	msg := string(data)
	if !strings.Contains(msg, "To: alice@example.com, bob@example.com\r\n") {
		t.Errorf("expected comma-joined To header, got:\n%s", msg)
	}
}

// TestBuildRFC5322_MalformedToReturnsError closes the #595 silent-swallow
// gap end-to-end: if buildRFC5322 is ever handed a malformed To value, it
// must return an error instead of producing a message with "To:" empty (or
// missing). The handler validates To via parseSendTo first, but the
// post-consolidation contract is that no path through buildRFC5322 silently
// hides a parse failure.
func TestBuildRFC5322_MalformedToReturnsError(t *testing.T) {
	req := sendRequest{
		From:    "noreply@atmo.rsvp",
		To:      json.RawMessage(`["alice@example.com"`), // unclosed array
		Subject: "Hi",
		Text:    "body",
	}
	_, err := buildRFC5322(req, "atmo.rsvp")
	if err == nil {
		t.Fatal("expected error for malformed To JSON, got nil")
	}
}
