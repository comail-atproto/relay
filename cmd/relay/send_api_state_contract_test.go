// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// State contract for POST /v1/send. Pins every auth-rejection branch
// and the validation-rejection branches that bookend the public-facing
// HTTP send API.
//
// /v1/send is the credentialed entry point that lets comail
// members submit transactional mail without setting up SMTP. It
// authenticates by (DID, API key) and applies the same per-member
// status checks as SMTP submission. Every rejection branch returns a
// JSON body with a stable `code` string the docs reference; a
// regression that flips a code or changes the status is breaking.
//
// Existing tests in send_api_test.go cover RFC 5322 building, parseSendTo
// validation, and the staging-mode 503 short-circuit. This file rounds
// out the auth-state and validation-state contracts.

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// sendAPITestRig holds the minimal bag a state-contract test needs:
// a *submissionHandler wired against an in-memory store, a seeded
// member with a known API key, and the parameter values to construct
// authenticated requests.
type sendAPITestRig struct {
	h      *submissionHandler
	store  *relaystore.Store
	did    string
	apiKey string
	domain string
}

// newSendAPITestRig seeds a single active member with a single domain
// and a working API key, then returns a submissionHandler ready to
// serve /v1/send requests. Reused across the auth-rejection table
// tests so each row only varies the request shape.
func newSendAPITestRig(t *testing.T) *sendAPITestRig {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return newSendAPITestRigWithStore(t, store)
}

func newSendAPITestRigWithStore(t *testing.T, store *relaystore.Store) *sendAPITestRig {
	t.Helper()

	// PLC DIDs must be exactly 24 base32-lower (a-z + 2-7) characters
	// after the prefix; see internal/did/did.go's plcRe.
	const did = "did:plc:aaaaaaaaaaaaaaaatodnsbsg"
	const domain = "send.example.test"
	const apiKey = "test-api-key-not-a-real-token-32"

	hash, err := relay.HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}

	// Real DKIM keys — submissionHandler.Lookup deserializes the
	// stored bytes via x509.ParsePKCS8PrivateKey. Fake bytes trip an
	// asn1 parse error before the auth check fires.
	dkim, err := relay.GenerateDKIMKeys("atmos20260101")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(dkim.RSAPriv)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(dkim.EdPriv)
	if err != nil {
		t.Fatalf("marshal Ed25519: %v", err)
	}

	if err := relaystoretest.EnrollMember(t.Context(), store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		Plan:        "business",
		HourlyLimit: 100,
		DailyLimit:  1000,
	}, &relaystore.MemberDomain{
		DID:          did,
		Domain:       domain,
		APIKeyHash:   hash,
		DKIMRSAPriv:  rsaBytes,
		DKIMEdPriv:   edBytes,
		DKIMSelector: "atmos20260101",
	}); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}

	return &sendAPITestRig{
		h:      &submissionHandler{store: store, accounts: store, cfg: &RelayConfig{}},
		store:  store,
		did:    did,
		apiKey: apiKey,
		domain: domain,
	}
}

// validBody returns a JSON body that satisfies every required-field
// check, so tests targeting auth/state rejections can use it without
// tripping a downstream validation gate.
func validBody(rig *sendAPITestRig) string {
	return `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hello","text":"world"}`
}

// authedRequest builds a request with valid DID + API key headers.
// Auth-failure tests override one piece at a time; validation tests
// pass through unchanged.
func authedRequest(rig *sendAPITestRig, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/send?did="+rig.did, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+rig.apiKey)
	req.Header.Set("Content-Type", "application/json")
	return req
}

// decodeError extracts the JSON error body so tests can assert on the
// stable `code` constant in addition to the HTTP status. Returns
// {Error: "", Code: ""} when the body isn't JSON (the staging-503
// path is plain text, for example).
func decodeError(body []byte) sendErrorResponse {
	var resp sendErrorResponse
	_ = json.Unmarshal(body, &resp)
	return resp
}

// TestSendAPI_AuthRejectionContract pins every auth-failure branch of
// HandleSendAPI. Each row's `code` is part of the public API contract
// — operator docs reference these strings, and clients dispatch on
// them. A regression that changes a code or status trips here loudly.
func TestSendAPI_AuthRejectionContract(t *testing.T) {
	rig := newSendAPITestRig(t)

	cases := []struct {
		name       string
		mutate     func(*http.Request)
		wantStatus int
		wantCode   string
	}{
		{
			name:       "missing DID — 400 AUTH_REQUIRED",
			mutate:     func(r *http.Request) { r.URL.RawQuery = "" }, // strips ?did=
			wantStatus: http.StatusBadRequest,
			wantCode:   "AUTH_REQUIRED",
		},
		{
			name: "invalid DID format — 400 INVALID_REQUEST",
			mutate: func(r *http.Request) {
				r.URL.RawQuery = "did=not-a-valid-did"
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
		},
		{
			name: "missing Authorization header — 401 AUTH_REQUIRED",
			mutate: func(r *http.Request) {
				r.Header.Del("Authorization")
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "AUTH_REQUIRED",
		},
		{
			name: "non-Bearer Authorization — 401 AUTH_REQUIRED",
			mutate: func(r *http.Request) {
				r.Header.Set("Authorization", "Basic Zm9vOmJhcg==")
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "AUTH_REQUIRED",
		},
		{
			name: "unknown DID — 401 AUTH_FAILED (timing-safe)",
			mutate: func(r *http.Request) {
				// 24-char base32-lower; valid format, no member exists.
				r.URL.RawQuery = "did=did:plc:aaaaaaaaaaaaaaaaz4uqrccn"
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "AUTH_FAILED",
		},
		{
			name: "wrong API key for known DID — 401 AUTH_FAILED",
			mutate: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer wrong-key")
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "AUTH_FAILED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := authedRequest(rig, validBody(rig))
			tc.mutate(req)
			rec := httptest.NewRecorder()
			rig.h.HandleSendAPI(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			gotErr := decodeError(rec.Body.Bytes())
			if gotErr.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q (full body=%q)", gotErr.Code, tc.wantCode, rec.Body.String())
			}
			if rec.Header().Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type = %q, want application/json (auth errors must be JSON for client dispatch)", rec.Header().Get("Content-Type"))
			}
		})
	}
}

// TestSendAPI_StatusRejectionContract pins the per-member-status
// rejection branches. These fire AFTER auth succeeds — a member with
// a valid API key but a status that disqualifies them gets 403 with
// a status-specific code so the client can show the right error.
func TestSendAPI_StatusRejectionContract(t *testing.T) {
	cases := []struct {
		name       string
		status     string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "suspended — 403 SUSPENDED",
			status:     relaystore.StatusSuspended,
			wantStatus: http.StatusForbidden,
			wantCode:   "SUSPENDED",
		},
		{
			name:       "pending — 403 PENDING",
			status:     relaystore.StatusPending,
			wantStatus: http.StatusForbidden,
			wantCode:   "PENDING",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t)
			if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, tc.status, "test"); err != nil {
				t.Fatalf("UpdateMemberStatus: %v", err)
			}

			rec := httptest.NewRecorder()
			rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			gotErr := decodeError(rec.Body.Bytes())
			if gotErr.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q (full body=%q)", gotErr.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

// TestSendAPI_ValidationRejectionContract pins the body-validation
// branches that fire post-auth. These all return 400 INVALID_REQUEST
// with a human-readable message. The handler MUST short-circuit
// before queuing — a regression that lets a malformed body through
// would surface as bounce-mail or as a header-injection vector.
func TestSendAPI_ValidationRejectionContract(t *testing.T) {
	rig := newSendAPITestRig(t)

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantCode   string
		wantErrHas string
	}{
		{
			name:       "invalid JSON — 400 INVALID_REQUEST",
			body:       `{not valid json`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "invalid JSON",
		},
		{
			name:       "missing from — 400",
			body:       `{"to":"a@b.test","subject":"s","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "from is required",
		},
		{
			name:       "malformed from — 400",
			body:       `{"from":"Alice <alice@send.example.test","to":"a@b.test","subject":"s","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "valid email address",
		},
		{
			name:       "missing subject — 400",
			body:       `{"from":"a@send.example.test","to":"b@c.test","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "subject is required",
		},
		{
			name:       "missing both text and html — 400",
			body:       `{"from":"a@send.example.test","to":"b@c.test","subject":"s"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "text or html",
		},
		{
			name:       "CRLF in subject (header injection) — 400",
			body:       `{"from":"a@send.example.test","to":"b@c.test","subject":"hello\r\nBcc: evil@a.com","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "newlines",
		},
		{
			name:       "empty recipient list — 400",
			body:       `{"from":"a@send.example.test","to":[],"subject":"s","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "at least one recipient",
		},
		{
			name:       "CRLF in recipient address — 400 (header injection prevention)",
			body:       `{"from":"a@send.example.test","to":"victim@example.com\r\nBcc: attacker@evil.com","subject":"s","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "newlines",
		},
		{
			name:       "from missing @ (malformed) — 400",
			body:       `{"from":"notanemail","to":"b@c.test","subject":"s","text":"t"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "INVALID_REQUEST",
			wantErrHas: "valid email address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rig.h.HandleSendAPI(rec, authedRequest(rig, tc.body))

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			gotErr := decodeError(rec.Body.Bytes())
			if gotErr.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q", gotErr.Code, tc.wantCode)
			}
			if tc.wantErrHas != "" && !strings.Contains(gotErr.Error, tc.wantErrHas) {
				t.Errorf("error message %q missing required substring %q", gotErr.Error, tc.wantErrHas)
			}
		})
	}
}

// TestSendAPI_DomainMismatch_403 pins that a sender domain different
// from the authenticated domain returns 403 DOMAIN_MISMATCH. Without
// this check, a member with a key for alice.test could spoof
// from:bob@victim.com — a classic SMTP-relay abuse vector.
func TestSendAPI_DomainMismatch_403(t *testing.T) {
	rig := newSendAPITestRig(t)

	// Use a domain that doesn't match rig.domain (send.example.test).
	body := `{"from":"alice@other-domain.test","to":"b@c.test","subject":"s","text":"t"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	gotErr := decodeError(rec.Body.Bytes())
	if gotErr.Code != "DOMAIN_MISMATCH" {
		t.Errorf("error code = %q, want DOMAIN_MISMATCH (full body=%q)", gotErr.Code, rec.Body.String())
	}
	if !strings.Contains(gotErr.Error, rig.domain) {
		t.Errorf("error message %q should name the authenticated domain %q so the caller can fix their from", gotErr.Error, rig.domain)
	}
}

// TestSendAPI_TooManyRecipients pins the 50-recipient cap. The cap
// is documented in the API surface and prevents a malicious or
// buggy client from amplifying a single request into hundreds of
// outbound messages — particularly important on shared-IP relays
// where a burst would tank reputation across all members.
func TestSendAPI_TooManyRecipients(t *testing.T) {
	rig := newSendAPITestRig(t)

	// Build a 51-recipient JSON array.
	var recipients []string
	for i := 0; i < 51; i++ {
		recipients = append(recipients, `"r`+strconv.Itoa(i)+`@example.test"`)
	}
	body := `{"from":"a@` + rig.domain + `","to":[` + strings.Join(recipients, ",") + `],"subject":"s","text":"t"}`

	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
	}
	gotErr := decodeError(rec.Body.Bytes())
	if gotErr.Code != "INVALID_REQUEST" {
		t.Errorf("error code = %q, want INVALID_REQUEST", gotErr.Code)
	}
	if !strings.Contains(gotErr.Error, "50") {
		t.Errorf("error message %q should name the limit so the caller can chunk their batch", gotErr.Error)
	}
}

// TestSendAPI_OversizeBody pins the 1 MiB request-body limit. The
// limit is enforced via io.LimitReader so the handler never reads
// more than (limit+1) bytes — a regression that drops the limit
// would let a malicious client OOM the relay with a single request.
func TestSendAPI_OversizeBody(t *testing.T) {
	rig := newSendAPITestRig(t)

	// Build a body well above the 1 MiB limit. Use a valid JSON
	// shell with a giant text body so the size-check fires before
	// the JSON parser tries to allocate the whole thing.
	prefix := `{"from":"a@send.example.test","to":"b@c.test","subject":"big","text":"`
	suffix := `"}`
	pad := bytes.Repeat([]byte("A"), maxSendBodySize+1)
	body := prefix + string(pad) + suffix

	req := httptest.NewRequest(http.MethodPost, "/v1/send?did="+rig.did, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+rig.apiKey)
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413 for oversize body; body=%q", rec.Code, truncateForLogSendAPI(rec.Body.String(), 200))
	}
	gotErr := decodeError(rec.Body.Bytes())
	if gotErr.Code != "INVALID_REQUEST" {
		t.Errorf("error code = %q, want INVALID_REQUEST", gotErr.Code)
	}
}

// TestSendAPI_NonPOST405 pins that every non-POST method short-
// circuits with Allow: POST + 405. The Allow header is the load-
// bearing piece — without it, RFC 7231 §6.5.5 says the response is
// invalid, and a curl -I probe would have no signal.
func TestSendAPI_NonPOST405(t *testing.T) {
	rig := newSendAPITestRig(t)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/v1/send", nil)
			rec := httptest.NewRecorder()
			rig.h.HandleSendAPI(rec, req)

			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s status = %d, want 405", method, rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != "POST" {
				t.Errorf("%s Allow = %q, want POST (RFC 7231 §6.5.5)", method, got)
			}
		})
	}
}

// truncateForLogSendAPI is package-local because cmd/relay (package
// main) doesn't share the truncateForLog helper from internal/admin/ui.
func truncateForLogSendAPI(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(truncated)"
}
