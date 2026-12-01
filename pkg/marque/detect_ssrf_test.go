// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// The loopback test server must be blocked by the supplied guarded client.
func TestResolvePDS_GuardedClient_RejectsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://reached.example"}]}`))
	}))
	defer srv.Close()

	guarded := ssrfguard.NewClient(2 * time.Second)
	c := NewClient(guarded, srv.URL, 2*time.Second)

	_, err := c.ResolvePDS(context.Background(), "did:plc:attacker")
	if err == nil {
		t.Fatal("ResolvePDS returned nil; expected SSRF rejection for loopback PLC URL")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
}

// The Marque client relies on the supplied HTTP client for network policy.
func TestResolvePDS_UnguardedClient_AllowsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://allowed.example"}]}`))
	}))
	defer srv.Close()

	c := NewClient(http.DefaultClient, srv.URL, 2*time.Second)

	endpoint, err := c.ResolvePDS(context.Background(), "did:plc:loopbackok")
	if err != nil {
		t.Fatalf("ResolvePDS: %v (unguarded client should reach loopback fine)", err)
	}
	if endpoint != "https://allowed.example" {
		t.Errorf("endpoint = %q, want https://allowed.example", endpoint)
	}
}

// A did:web document request must also pass the guarded dialer.
func TestResolvePDS_GuardedClient_RejectsLoopbackDIDWeb(t *testing.T) {
	guarded := ssrfguard.NewClient(2 * time.Second)
	c := NewClient(guarded, "", 2*time.Second)

	_, err := c.ResolvePDS(context.Background(), "did:web:127.0.0.1")
	if err == nil {
		t.Fatal("ResolvePDS returned nil; expected SSRF rejection for did:web pointing at loopback")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
}
