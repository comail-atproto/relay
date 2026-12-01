// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// TestDIDResolver_GuardedClient_RejectsLoopback is the red-before-green
// proof for chainlink #591. When the DID resolver is constructed with
// the SSRF-guarded client (the production wiring), it must refuse to
// fetch a did:web document whose hostname resolves to loopback — even
// if the attacker controls the DID.
//
// The test uses an httptest server (always bound to 127.0.0.1) as the
// stand-in for an attacker-controlled hostname whose DNS resolves into
// private space. The PLC URL is pointed at the loopback server; a real
// did:plc fetch would go there and complete a roundtrip, but the
// guarded dialer rejects the dial before the kernel connects.
func TestDIDResolver_GuardedClient_RejectsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// If we ever reach here, the guard let a private-network dial
		// through — the test will fail because we expect Do() to error.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(DIDDocument{ID: "did:plc:shouldnotreachhere"})
	}))
	defer srv.Close()

	guarded := ssrfguard.NewClient(2 * time.Second)
	resolver := NewDIDResolver(guarded, srv.URL)

	_, err := resolver.ResolveSigningKey(context.Background(), "did:plc:attacker")
	if err == nil {
		t.Fatal("ResolveSigningKey returned nil; expected SSRF rejection for loopback target")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
}

// TestDIDResolver_UnguardedClient_AllowsLoopback is the regression test
// pinning that the resolver itself does NOT enforce SSRF — only the
// http.Client wired by main.go does. This is important so existing tests
// that inject srv.Client() against an httptest server keep working, and
// so callers that want a different network policy (e.g. an internal
// admin tool) can opt out.
func TestDIDResolver_UnguardedClient_AllowsLoopback(t *testing.T) {
	doc := DIDDocument{
		ID: "did:plc:loopbacktest",
		VerificationMethod: []VerificationMethod{
			{
				ID:                 "did:plc:loopbacktest#atproto",
				Type:               "Multikey",
				PublicKeyMultibase: "zQ3shLoopbackKey",
			},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	// Unguarded — uses srv.Client() which has no Dialer.Control hook.
	resolver := NewDIDResolver(srv.Client(), srv.URL)
	key, err := resolver.ResolveSigningKey(context.Background(), "did:plc:loopbacktest")
	if err != nil {
		t.Fatalf("ResolveSigningKey: %v (unguarded client should reach loopback fine)", err)
	}
	if key != "zQ3shLoopbackKey" {
		t.Errorf("key = %q, want zQ3shLoopbackKey", key)
	}
}

// TestDIDResolver_GuardedClient_RejectsLoopbackWellKnown covers the
// handle-resolution path: ResolveHandle hits
// https://{handle}/.well-known/atproto-did, and a handle that resolves
// into private space must be refused.
//
// Since the production resolveHandleHTTPS function hardcodes the
// https:// scheme + the handle as the host, we exercise this directly
// at the resolveHandleHTTPS helper using a loopback URL. The race
// wrapper in ResolveHandle delegates to the same client.Do call.
func TestDIDResolver_GuardedClient_RejectsLoopbackWellKnown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// If the guard slips, we'd return a valid DID and the test
		// would mistakenly pass via the happy path.
		_, _ = w.Write([]byte("did:plc:shouldnotreach"))
	}))
	defer srv.Close()

	guarded := ssrfguard.NewClient(2 * time.Second)
	resolver := NewDIDResolver(guarded, "")

	// Drive client.Do directly at the loopback well-known endpoint —
	// mirrors what resolveHandleHTTPS does internally, without needing
	// to stub DNS for a handle whose well-known URL is hardcoded https.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/.well-known/atproto-did", nil)
	resp, err := resolver.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("client.Do reached loopback well-known; expected SSRF rejection")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
}
