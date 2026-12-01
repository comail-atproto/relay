// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"math"
	gosmtp "net/smtp"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestSMTPAuth_TimingEqualization_UnknownDIDvsBadKey asserts that the
// SMTP AUTH path takes statistically indistinguishable time on the
// "unknown DID" branch and the "known DID, wrong API key" branch.
//
// Threat (chainlink #592 / CR-6): without a bcrypt-shaped CPU burn on
// the unknown-DID path, an attacker with SMTP submission access can
// enumerate registered DIDs by timing AUTH responses — known DIDs
// return ~100ms (bcrypt verify against the stored hash) and unknown
// DIDs return ~1ms (short-circuit on nil from MemberLookupFunc), a
// ~100x oracle.
//
// The mitigation mirrors the HTTP /v1/send path in cmd/relay/send_api.go
// and the admin self-service endpoints in internal/admin/api_member_self.go:
// on the unknown-DID branch, burn a bcrypt.CompareHashAndPassword cycle
// against a process-local dummy hash so the timing matches the real
// verify path.
//
// The assertion uses a ratio of mean response times rather than absolute
// thresholds because CI workers have variable per-call bcrypt cost. The
// ratio for an unmitigated server is roughly 50-200x; the ratio for a
// mitigated server is near 1.0 with some jitter. A bound of < 2.0 is
// loose enough to absorb CI variance and tight enough that a missing
// burn fails the test.
func TestSMTPAuth_TimingEqualization_UnknownDIDvsBadKey(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping bcrypt timing test in -short mode")
	}

	knownDID := "did:plc:knownuser"
	apiKey := "atmos_correctkey_for_timing"
	hash, err := HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}

	// Lookup returns the known member only for knownDID; any other DID
	// returns (nil, nil), which is the "unknown DID" branch we are
	// trying to make indistinguishable.
	lookup := func(ctx context.Context, did string) (*MemberWithDomains, error) {
		if did == knownDID {
			return &MemberWithDomains{
				DID:    knownDID,
				Status: relaystore.StatusActive,
				Domains: []DomainInfo{{
					Domain:     "example.com",
					APIKeyHash: hash,
				}},
			}, nil
		}
		return nil, nil
	}

	srv, addr, cleanup := testSMTPServer(t, lookup, nil, nil)
	defer cleanup()

	// This test measures the bcrypt-burn timing equalization, which requires
	// dozens of failed AUTH attempts from one loopback IP. The per-IP
	// AUTH-failure throttle would short-circuit most of those before the
	// bcrypt work runs (skewing the measurement), so disable it here — the
	// throttle has its own dedicated tests (auth_throttle_test.go).
	srv.disableAuthThrottle()

	// Warm-up: do a couple of throwaway AUTH attempts so any first-call
	// allocation/connection setup doesn't bias the first measured sample.
	for i := 0; i < 2; i++ {
		attemptAuth(t, addr, "did:plc:warmup", "atmos_warmupkey")
	}

	const samples = 20

	// Interleave the two branches instead of measuring separate concurrent
	// batches. Separate bcrypt bursts make the first batch absorb scheduler,
	// CPU-frequency, and thermal ramp-up costs while the second runs on a warm
	// worker. That batch-order bias can exceed the deliberately loose 2x
	// security bound even though both branches perform one bcrypt comparison.
	// Alternating order also prevents a slow drift from consistently favoring
	// either branch and matches how a remote attacker would collect samples.
	var unknownTotal, knownBadKeyTotal time.Duration
	for i := 0; i < samples; i++ {
		if i%2 == 0 {
			unknownTotal += attemptAuth(t, addr, "did:plc:doesnotexist", "atmos_anykey")
			knownBadKeyTotal += attemptAuth(t, addr, knownDID, "atmos_wrongkey")
		} else {
			knownBadKeyTotal += attemptAuth(t, addr, knownDID, "atmos_wrongkey")
			unknownTotal += attemptAuth(t, addr, "did:plc:doesnotexist", "atmos_anykey")
		}
	}

	unknownMean := unknownTotal / samples
	knownBadKeyMean := knownBadKeyTotal / samples

	t.Logf("unknown-DID mean=%s  known-DID/bad-key mean=%s", unknownMean, knownBadKeyMean)

	if unknownMean <= 0 || knownBadKeyMean <= 0 {
		t.Fatalf("non-positive timing measurement: unknown=%s known=%s", unknownMean, knownBadKeyMean)
	}

	// Ratio = max(a, b) / min(a, b). For a mitigated server this is
	// near 1.0; for an unmitigated server it is roughly 50-200x.
	larger := math.Max(float64(unknownMean), float64(knownBadKeyMean))
	smaller := math.Min(float64(unknownMean), float64(knownBadKeyMean))
	ratio := larger / smaller

	t.Logf("ratio=%.2fx (unmitigated typical 50-200x; mitigated near 1.0)", ratio)

	const maxRatio = 2.0
	if ratio >= maxRatio {
		t.Fatalf("SMTP AUTH timing oracle: unknown-DID vs known-DID/bad-key ratio %.2fx >= %.2fx (unknown=%s, known=%s) — bcrypt-burn mitigation missing on unknown-DID branch",
			ratio, maxRatio, unknownMean, knownBadKeyMean)
	}
}

// attemptAuth opens a fresh SMTP connection, issues AUTH PLAIN with the
// supplied creds, and returns how long that AUTH command took. The
// connection lifecycle (Dial, Auth, Close) is intentionally included
// in the measurement so unrelated per-connection costs equally bias
// both branches and cancel out in the ratio. AUTH itself is the only
// step where the unknown-DID-vs-bcrypt-burn divergence lives, so the
// dominant signal is still bcrypt.
//
// Authentication failure is the expected outcome — we are measuring
// failed auth latency on two different failure branches — so a non-nil
// error from c.Auth is silently consumed.
func attemptAuth(t *testing.T, addr, did, key string) time.Duration {
	t.Helper()
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, key, "127.0.0.1")
	start := time.Now()
	_ = c.Auth(auth) // failure expected; we care about latency
	return time.Since(start)
}
