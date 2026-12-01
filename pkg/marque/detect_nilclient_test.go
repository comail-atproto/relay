// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"net/http"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// What is evaluated: NewClient's nil fallback is an SSRF-guarded client, so
// a caller that forgets to supply one cannot dial private networks through
// attacker-chosen DID hosts.
// Why it matters: DID documents and PDS endpoints choose the hosts this
// client contacts; the nil fallback previously had no network policy.
// Inputs: a nil httpClient and a loopback test server as the PLC directory.
// Pass criterion: ResolvePDS fails with an SSRF rejection instead of
// reaching the loopback server. Runtime cost: one local HTTP round trip.
func TestNewClient_NilClientDefaultsToGuarded(t *testing.T) {
	srv := newFakePLC(t)
	srv.docs["did:plc:nilclient0000000000000000"] = "https://pds.example.com/"

	c := NewClient(nil, srv.server.URL, 2*time.Second)
	if _, err := c.ResolvePDS(t.Context(), "did:plc:nilclient0000000000000000"); err == nil {
		t.Fatal("ResolvePDS reached a loopback host with the nil-client default; want SSRF rejection")
	}

	// An explicitly supplied client keeps its own policy, including plain
	// clients for operator-configured loopback destinations.
	plain := NewClient(http.DefaultClient, srv.server.URL, 2*time.Second)
	if _, err := plain.ResolvePDS(t.Context(), "did:plc:nilclient0000000000000000"); err != nil {
		t.Fatalf("explicit plain client rejected: %v", err)
	}
}

// Guarded and explicit clients must behave identically for the default
// constructor path used by production wiring.
func TestNewClient_GuardedExplicitMatchesDefault(t *testing.T) {
	def := NewClient(nil, "https://plc.directory", 0)
	guarded := NewClient(ssrfguard.NewClient(DefaultTimeout), "https://plc.directory", 0)
	if def.http.Timeout != guarded.http.Timeout {
		t.Errorf("default timeout = %v, want %v", def.http, guarded.http)
	}
}
