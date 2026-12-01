// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// What is evaluated: NewHTTPReputationClient rejects a nil HTTP client
// instead of silently constructing an unguarded one.
// Why it matters: a misconfigured or attacker-influenced base URL must not
// gain an unguarded dial path by omission; constructors fail closed at
// startup like the rest of the relay.
// Inputs: nil and non-nil client arguments.
// Pass criterion: nil panics with a clear message; explicit clients
// (guarded or plain) are accepted. Runtime cost: negligible.
func TestNewHTTPReputationClient_RejectsNilClient(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("NewHTTPReputationClient(nil) returned; want panic")
		}
		msg, ok := r.(string)
		if !ok || !strings.Contains(msg, "httpClient is required") {
			t.Errorf("panic = %v; want message mentioning httpClient is required", r)
		}
	}()
	_ = NewHTTPReputationClient("https://relay.example", "token", nil)
}

// Explicit clients of both kinds are accepted: guarded for public
// destinations, plain for operator-configured private or loopback listeners.
func TestNewHTTPReputationClient_AcceptsExplicitClients(t *testing.T) {
	_ = NewHTTPReputationClient("https://relay.example", "token", ssrfguard.NewClient(10*time.Second))
	_ = NewHTTPReputationClient("https://relay.example", "token", &http.Client{Timeout: 10 * time.Second})
}
