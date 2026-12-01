// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build network

// Network-gated tests that hit real DNS and real HTTPS. Skipped in CI;
// run locally with: go test -tags=network ./internal/relay/ -run Network
//
// These pin specific real-world handles whose resolution shape we care
// about — particularly boscolo.co, whose root has a redirect that traps
// /.well-known/atproto-did and used to hang the resolver. The fix makes
// HTTPS and DNS race; DNS wins in milliseconds even though HTTPS never
// returns.

package relay

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// TestNetwork_ResolveHandle_BoscoloCo is the live regression test for
// the boscolo.co class of failure. Pre-fix this would time out (HTTPS
// burns the 5s budget on a redirect that never resolves to a DID).
// Post-fix, DNS wins the race in well under a second.
func TestNetwork_ResolveHandle_BoscoloCo(t *testing.T) {
	resolver := NewDIDResolver(&http.Client{Timeout: 10 * time.Second}, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	did, err := resolver.ResolveHandle(ctx, "boscolo.co")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ResolveHandle(boscolo.co) failed after %s: %v", elapsed, err)
	}

	const wantDID = "did:plc:aaaaaaaaaaaaaaaaw72rgxfp"
	if did != wantDID {
		t.Errorf("did = %q, want %q", did, wantDID)
	}

	// DNS should answer in well under a second. If we're anywhere near
	// the 5s budget, the parallel race regressed and we're back to
	// HTTPS-first sequential semantics.
	if elapsed > 2*time.Second {
		t.Errorf("ResolveHandle took %s, expected DNS to win the race in <2s", elapsed)
	}
	t.Logf("boscolo.co → %s in %s", did, elapsed)
}
