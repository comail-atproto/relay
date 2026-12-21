// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Contract tests for POST /xrpc/email.atmos.sendMessage — the
// service-auth XRPC send endpoint (Gitea #1356).
//
// Composition under test: an app presents a service-auth JWT; the
// handler verifies it via serviceauth.Verify (issue 2/4), looks up the
// active app grant for (iss DID, From-address domain) (issue 1/4), and
// executes the send AS the granting member through the exact same
// pipeline /v1/send uses. The only difference between this path and an
// API-key send is how the member context was established.
//
// What's pinned here:
//
//   1. End-to-end happy path: fixture app DID + grant row + signed
//      token → 200, message row MsgQueued, queue entry, SendCount
//      ratchet — the same bookkeeping as an API-key send.
//   2. Revoked grant → 403 GrantRequired.
//   3. No grant at all → 403 GrantRequired.
//   4. Grant for a different domain than the From: address → 403
//      GrantRequired (the grant is domain-scoped).
//   5. Wrong lxm in the token → 401 WrongLxm.
//   6. Auth failure classes map to distinct XRPC error names
//      (AuthRequired / BadJwtAlg / WrongAudience / ExpiredToken).
//   7. jti replay → second request 401 ReplayedToken.
//   8. Verifier not configured (no serviceDID) → 501 NotConfigured.
//   9. Suspended granting member → 403 AccountSuspended.
//  10. Non-POST → 405 MethodNotAllowed.
//  11. The lexicon JSON exists, is well-formed, and follows the
//      family conventions (id matches NSID + file path, type is
//      procedure, input mirrors the /v1/send request shape).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/lexicons"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// xrpcTestServiceDID is the relay's own service DID for these tests —
// production uses did:web:smtp.atmos.email via cfg.ServiceDID.
const xrpcTestServiceDID = "did:web:smtp.atmos.test"

// xrpcTestAppDID is the calling app's DID. PLC DIDs must be exactly
// 24 base32-lower characters after the prefix (internal/did).
const xrpcTestAppDID = "did:plc:aaaaaaaaaaaaaaaatwnzxrfm"

// xrpcFixtureResolver serves DID documents from an in-memory map so
// tests never touch the network.
type xrpcFixtureResolver struct {
	docs map[string]serviceauth.DIDDocument
}

func (f *xrpcFixtureResolver) ResolveDIDDocument(_ context.Context, did string) (*serviceauth.DIDDocument, error) {
	doc, ok := f.docs[did]
	if !ok {
		return nil, fmt.Errorf("xrpc test: DID not found: %s", did)
	}
	return &doc, nil
}

// withServiceAuth wires a serviceauth.Verifier (expected aud =
// xrpcTestServiceDID) into the rig's handler, backed by a fixture
// resolver that knows the app DID's signing key. Returns the app's
// private key for token minting.
func (rig *sendAPITestRig) withServiceAuth(t *testing.T) atcrypto.PrivateKey {
	t.Helper()
	priv, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatalf("GeneratePrivateKeyK256: %v", err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	resolver := &xrpcFixtureResolver{docs: map[string]serviceauth.DIDDocument{
		xrpcTestAppDID: {
			ID: xrpcTestAppDID,
			VerificationMethod: []serviceauth.VerificationMethod{
				{
					ID:                 xrpcTestAppDID + "#atproto",
					Type:               "Multikey",
					PublicKeyMultibase: pub.Multibase(),
				},
			},
		},
	}}
	rig.h.serviceAuth = serviceauth.NewVerifier(xrpcTestServiceDID, resolver, rig.h.store)
	return priv
}

// mintXRPCToken builds a compact ES256K service-auth JWT signed with
// privKey. Mirrors the helper in internal/serviceauth tests.
func mintXRPCToken(t *testing.T, privKey atcrypto.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"typ": "JWT", "alg": "ES256K"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig, err := privKey.HashAndSign([]byte(signingInput))
	if err != nil {
		t.Fatalf("HashAndSign: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// xrpcClaims returns a valid claim set for the send endpoint; tests
// mutate individual claims to drive rejection branches.
func xrpcClaims(jti string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": xrpcTestAppDID,
		"aud": xrpcTestServiceDID,
		"exp": now + 300,
		"iat": now,
		"lxm": lxmSendMessage,
		"jti": jti,
	}
}

// xrpcRequest builds a POST /xrpc/email.atmos.sendMessage carrying the
// given bearer token and JSON body.
func xrpcRequest(token, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/xrpc/email.atmos.sendMessage", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

// decodeXRPCError extracts the XRPC {error, message} convention body.
func decodeXRPCError(t *testing.T, body []byte) (name, message string) {
	t.Helper()
	var resp struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("XRPC error body not JSON: %v; body=%q", err, body)
	}
	return resp.Error, resp.Message
}

// grantApp inserts an active app_grants row binding the test app DID
// to the rig member's domain.
func grantApp(t *testing.T, rig *sendAPITestRig) *relaystore.AppGrant {
	t.Helper()
	g := &relaystore.AppGrant{
		MemberDID: rig.did,
		AppDID:    xrpcTestAppDID,
		Domain:    rig.domain,
	}
	if err := relaystoretest.CreateAppGrant(t.Context(), rig.store, g); err != nil {
		t.Fatalf("CreateAppGrant: %v", err)
	}
	return g
}

// TestXRPCSend_HappyPath_E2E pins the acceptance criterion: fixture
// app DID + grant row + signed token → the send is accepted and
// visible through the same bookkeeping as an API-key send (messages
// row MsgQueued, queue entry, SendCount ratchet).
func TestXRPCSend_HappyPath_E2E(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-happy-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	var resp sendResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response not JSON: %v; body=%q", err, rec.Body.String())
	}
	if len(resp.Accepted) != 1 {
		t.Fatalf("accepted = %d, want 1; body=%q", len(resp.Accepted), rec.Body.String())
	}
	if len(resp.Rejected) != 0 {
		t.Errorf("rejected = %d, want 0", len(resp.Rejected))
	}
	if resp.Accepted[0].Recipient != "bob@example.test" {
		t.Errorf("accepted[0].Recipient = %q, want bob@example.test", resp.Accepted[0].Recipient)
	}
	if resp.Accepted[0].MessageID == 0 {
		t.Error("accepted[0].MessageID = 0, want non-zero")
	}

	// Same bookkeeping as an API-key send — message row attributed to
	// the GRANTING MEMBER's DID with MsgQueued status.
	msg, err := rig.store.GetMessage(t.Context(), resp.Accepted[0].MessageID)
	if err != nil {
		t.Fatalf("GetMessage(%d): %v", resp.Accepted[0].MessageID, err)
	}
	if msg == nil {
		t.Fatal("messages row missing for accepted MessageID")
	}
	if msg.Status != relaystore.MsgQueued {
		t.Errorf("messages.Status = %q, want %q", msg.Status, relaystore.MsgQueued)
	}
	if msg.MemberDID != rig.did {
		t.Errorf("messages.MemberDID = %q, want granting member %q", msg.MemberDID, rig.did)
	}

	if depth := rig.h.queue.Depth(); depth != 1 {
		t.Errorf("queue depth = %d, want 1", depth)
	}

	// SendCount ratchet fires exactly as on /v1/send.
	m, err := rig.store.GetMember(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatal("member missing post-send")
	}
	if m.SendCount != 1 {
		t.Errorf("SendCount = %d after one successful send, want 1", m.SendCount)
	}
}

func TestXRPCSendActiveGrantDoesNotOutliveSenderDomainControl(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{}

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-control-revoked-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "DOMAIN_CONTROL_INVALID" {
		t.Fatalf("error = %q, want DOMAIN_CONTROL_INVALID", name)
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
}

// TestXRPCSend_RevokedGrant_GrantRequired pins the acceptance
// criterion: revoked grant → 403 GrantRequired, nothing enqueued.
func TestXRPCSend_RevokedGrant_GrantRequired(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	g := grantApp(t, rig)
	if err := relaystoretest.RevokeAppGrant(t.Context(), rig.store, g.ID, rig.did); err != nil {
		t.Fatalf("RevokeAppGrant: %v", err)
	}

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-revoked-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "GrantRequired" {
		t.Errorf("error = %q, want GrantRequired", name)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0", depth)
	}
}

// TestXRPCSend_NoGrant_GrantRequired: a verified app token with no
// grant row at all must also produce 403 GrantRequired.
func TestXRPCSend_NoGrant_GrantRequired(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-nogrant-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "GrantRequired" {
		t.Errorf("error = %q, want GrantRequired", name)
	}
}

// TestXRPCSend_GrantForOtherDomain_GrantRequired: grants are
// domain-scoped — a grant for the member's domain does not authorize
// sending From: a different domain.
func TestXRPCSend_GrantForOtherDomain_GrantRequired(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig) // grant covers rig.domain only

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-otherdomain-1"))
	body := `{"from":"alice@other.example.test","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "GrantRequired" {
		t.Errorf("error = %q, want GrantRequired", name)
	}
}

// TestXRPCSend_WrongLxm_Rejected pins the acceptance criterion:
// a token bound to a different method (lxm) must be rejected.
func TestXRPCSend_WrongLxm_Rejected(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)

	claims := xrpcClaims("jti-xrpc-wronglxm-1")
	claims["lxm"] = "com.atproto.server.getServiceAuth"
	token := mintXRPCToken(t, priv, claims)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "WrongLxm" {
		t.Errorf("error = %q, want WrongLxm", name)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0", depth)
	}
}

// TestXRPCSend_AuthFailureClasses pins the distinct XRPC error name
// per serviceauth failure class.
func TestXRPCSend_AuthFailureClasses(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`

	cases := []struct {
		name       string
		token      func() string
		wantStatus int
		wantError  string
	}{
		{
			name:       "missing Authorization — AuthRequired",
			token:      func() string { return "" },
			wantStatus: http.StatusUnauthorized,
			wantError:  "AuthRequired",
		},
		{
			name:       "malformed token — BadJwtAlg",
			token:      func() string { return "not-a-jwt" },
			wantStatus: http.StatusUnauthorized,
			wantError:  "BadJwtAlg",
		},
		{
			name: "wrong audience — WrongAudience",
			token: func() string {
				claims := xrpcClaims("jti-xrpc-wrongaud-1")
				claims["aud"] = "did:web:other.example.test"
				return mintXRPCToken(t, priv, claims)
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "WrongAudience",
		},
		{
			name: "expired token — ExpiredToken",
			token: func() string {
				now := time.Now().Unix()
				claims := xrpcClaims("jti-xrpc-expired-1")
				claims["exp"] = now - 600
				claims["iat"] = now - 900
				return mintXRPCToken(t, priv, claims)
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "ExpiredToken",
		},
		{
			name: "unresolvable issuer — UnresolvableIssuer",
			token: func() string {
				claims := xrpcClaims("jti-xrpc-unresolvable-1")
				claims["iss"] = "did:plc:aaaaaaaaaaaaaaaaplylu2xa"
				return mintXRPCToken(t, priv, claims)
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "UnresolvableIssuer",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rig.h.HandleXRPCSendMessage(rec, xrpcRequest(tc.token(), body))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != tc.wantError {
				t.Errorf("error = %q, want %q", name, tc.wantError)
			}
		})
	}

	// Nothing reached the pipeline across all rejection branches.
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0", depth)
	}
}

// TestXRPCSend_ReplayedJTI: the same token presented twice must fail
// the second time with ReplayedToken — the replay cache is live on
// this surface.
func TestXRPCSend_ReplayedJTI(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-replay-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`

	rec1 := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec1, xrpcRequest(token, body))
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200; body=%q", rec1.Code, rec1.Body.String())
	}

	rec2 := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec2, xrpcRequest(token, body))
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed request: status = %d, want 401; body=%q", rec2.Code, rec2.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec2.Body.Bytes()); name != "ReplayedToken" {
		t.Errorf("error = %q, want ReplayedToken", name)
	}
}

// TestXRPCSend_NotConfigured: a relay without cfg.ServiceDID has no
// verifier wired; the endpoint must refuse rather than panic or
// silently accept.
func TestXRPCSend_NotConfigured(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	// no withServiceAuth — rig.h.serviceAuth stays nil

	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest("some-token", validBody(rig)))

	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "NotConfigured" {
		t.Errorf("error = %q, want NotConfigured", name)
	}
}

// TestXRPCSend_SuspendedMember: the granting member's status gates the
// send exactly as it does for an API-key send.
func TestXRPCSend_SuspendedMember(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)
	if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}

	token := mintXRPCToken(t, priv, xrpcClaims("jti-xrpc-suspended-1"))
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "AccountSuspended" {
		t.Errorf("error = %q, want AccountSuspended", name)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0", depth)
	}
}

func TestXRPCSend_FinalAccountGateErrorsAreStable(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*sendAPITestRig) error
		wantStatus int
		wantCode   string
	}{
		{
			name: "account becomes inactive",
			mutate: func(rig *sendAPITestRig) error {
				return relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test suspension")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "SUSPENDED",
		},
		{
			name: "account policy store becomes unavailable",
			mutate: func(rig *sendAPITestRig) error {
				return rig.store.Close()
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "TEMPORARILY_UNAVAILABLE",
		},
		{
			name: "domain becomes paused",
			mutate: func(rig *sendAPITestRig) error {
				return rig.store.PauseDomain(t.Context(), rig.domain, "test reputation pause")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "SUSPENDED",
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			priv := rig.withServiceAuth(t)
			grantApp(t, rig)
			var requests atomic.Int64
			ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 2 {
					if err := tc.mutate(rig); err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"labels":{}}`))
			}))
			t.Cleanup(ospreyAPI.Close)
			rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

			token := mintXRPCToken(t, priv, xrpcClaims(fmt.Sprintf("jti-xrpc-final-gate-%d", i)))
			body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
			rec := httptest.NewRecorder()
			rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != tc.wantCode {
				t.Fatalf("error = %q, want %q; body=%q", name, tc.wantCode, rec.Body.String())
			}
			if depth := rig.h.queue.Depth(); depth != 0 {
				t.Fatalf("queue depth = %d, want 0", depth)
			}
		})
	}
}

// TestXRPCSend_MethodNotAllowed: only POST is served.
func TestXRPCSend_MethodNotAllowed(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.withServiceAuth(t)

	req := httptest.NewRequest(http.MethodGet, "/xrpc/email.atmos.sendMessage", nil)
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405; body=%q", rec.Code, rec.Body.String())
	}
	if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "MethodNotAllowed" {
		t.Errorf("error = %q, want MethodNotAllowed", name)
	}
}

// TestXRPCSend_InvalidBody: send-pipeline validation failures surface
// as InvalidRequest with the same gating as /v1/send.
func TestXRPCSend_InvalidBody(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	priv := rig.withServiceAuth(t)
	grantApp(t, rig)

	cases := []struct {
		name string
		body string
	}{
		{"not JSON", `{{{`},
		{"missing from", `{"to":"bob@example.test","subject":"hi","text":"x"}`},
		{"missing subject", `{"from":"alice@` + rig.domain + `","to":"bob@example.test","text":"x"}`},
		{"missing body", `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi"}`},
		{"CRLF in subject", `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi\r\nX-Evil: 1","text":"x"}`},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := mintXRPCToken(t, priv, xrpcClaims(fmt.Sprintf("jti-xrpc-invalid-%d", i)))
			rec := httptest.NewRecorder()
			rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
			}
			if name, _ := decodeXRPCError(t, rec.Body.Bytes()); name != "InvalidRequest" {
				t.Errorf("error = %q, want InvalidRequest", name)
			}
		})
	}
}

// TestSendMessageLexicon_FamilyConventions validates the new lexicon
// JSON file against the conventions in lexicons/README.md: NSID under
// email.atmos.* (authority atmos.email), file path mirrors the NSID,
// well-formed lexicon-1 document whose main def is a procedure with a
// JSON input mirroring the /v1/send request shape.
func TestSendMessageLexicon_FamilyConventions(t *testing.T) {
	data, err := lexicons.Schemas.ReadFile("email/atmos/sendMessage.json")
	if err != nil {
		t.Fatalf("read lexicon: %v", err)
	}

	var doc struct {
		Lexicon int    `json:"lexicon"`
		ID      string `json:"id"`
		Defs    map[string]struct {
			Type   string `json:"type"`
			Errors []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"errors"`
			Input *struct {
				Encoding string `json:"encoding"`
				Schema   struct {
					Type       string         `json:"type"`
					Required   []string       `json:"required"`
					Properties map[string]any `json:"properties"`
				} `json:"schema"`
			} `json:"input"`
		} `json:"defs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("lexicon not valid JSON: %v", err)
	}

	if doc.Lexicon != 1 {
		t.Errorf("lexicon = %d, want 1", doc.Lexicon)
	}
	if doc.ID != lxmSendMessage {
		t.Errorf("id = %q, want %q (must match the lxm the handler enforces)", doc.ID, lxmSendMessage)
	}
	if doc.ID != "email.atmos.sendMessage" {
		t.Errorf("id = %q, want email.atmos.sendMessage (NSID must reverse to atmos.email + match file path)", doc.ID)
	}

	main, ok := doc.Defs["main"]
	if !ok {
		t.Fatal("defs.main missing")
	}
	if main.Type != "procedure" {
		t.Errorf("defs.main.type = %q, want procedure", main.Type)
	}
	if main.Input == nil {
		t.Fatal("defs.main.input missing")
	}
	if main.Input.Encoding != "application/json" {
		t.Errorf("input.encoding = %q, want application/json", main.Input.Encoding)
	}
	// Input mirrors the /v1/send request shape.
	for _, field := range []string{"from", "to", "subject", "text", "html", "category"} {
		if _, ok := main.Input.Schema.Properties[field]; !ok {
			t.Errorf("input.schema.properties missing %q (must mirror /v1/send request shape)", field)
		}
	}
	for _, field := range []string{"from", "to", "subject"} {
		found := false
		for _, r := range main.Input.Schema.Required {
			if r == field {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("input.schema.required missing %q", field)
		}
	}
	// Credit errors pass through from the send pipeline: HTTP 402 for an
	// unfunded sender and HTTP 503 when the credit budget is unavailable.
	errorDescriptions := make(map[string]string, len(main.Errors))
	for _, lexErr := range main.Errors {
		errorDescriptions[lexErr.Name] = lexErr.Description
	}
	if _, ok := errorDescriptions["INSUFFICIENT_CREDITS"]; !ok {
		t.Error("errors missing INSUFFICIENT_CREDITS (HTTP 402 from the send pipeline)")
	}
	if desc, ok := errorDescriptions["TEMPORARILY_UNAVAILABLE"]; !ok || !strings.Contains(desc, "credit budget") {
		t.Errorf("TEMPORARILY_UNAVAILABLE must cover credit-budget outages, got %q", desc)
	}
}
