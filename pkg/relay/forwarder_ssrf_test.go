// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// guardedDialForTest returns a dialMX function that applies ssrfguard.DialControl
// before dialing — identical to what the production deliverMessage does after
// the fix. Tests use this to confirm that blocked IPs produce a permanent
// bounce, not a deferred retry.
func guardedDialForTest() func(ctx context.Context, mxHost string) (net.Conn, error) {
	return func(ctx context.Context, mxHost string) (net.Conn, error) {
		d := net.Dialer{
			Timeout: defaultMXDialTimeout,
			Control: ssrfguard.DialControl,
		}
		return d.DialContext(ctx, "tcp", mxHost+":25")
	}
}

// fakeMX returns a lookupMX stub that resolves any domain to a single MX
// whose host is the given literal string (IP or hostname).
func fakeMX(host string) func(ctx context.Context, domain string) ([]*net.MX, error) {
	return func(_ context.Context, _ string) ([]*net.MX, error) {
		return []*net.MX{{Host: host, Pref: 10}}, nil
	}
}

func forwarderSSRFEntry() *QueueEntry {
	return &QueueEntry{
		ID:        99,
		From:      "bounce+test@atmos.email",
		To:        NewRecipientFromEmail("victim@ssrf-target.test"),
		Data:      []byte("From: test@atmos.email\r\nTo: victim@ssrf-target.test\r\nSubject: ssrf\r\n\r\nbody\r\n"),
		MemberDID: "did:plc:attacker",
	}
}

// isSSRFBounce returns true when result is a permanent bounce caused by the
// SSRF guard. After the fix, SSRF-blocked deliveries must be bounced (not
// deferred) so they are never retried.
func isSSRFBounce(result DeliveryResult) bool {
	return result.Status == "bounced" &&
		strings.Contains(result.Error, ssrfguard.ErrUnsafeAddress.Error())
}

// TestForwarderSSRF_BlocksLoopbackIPv4 — forward_to MX resolves to 127.0.0.1.
func TestForwarderSSRF_BlocksLoopbackIPv4(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("127.0.0.1"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 127.0.0.1", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksLoopbackIPv6 — forward_to MX resolves to [::1].
// IPv6 addresses require bracket notation when concatenated with a port
// (RFC 3986 §3.2.2), so the MX host is supplied with brackets.
func TestForwarderSSRF_BlocksLoopbackIPv6(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("[::1]"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for [::1]", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksMetadataIP — 169.254.169.254 cloud metadata endpoint.
func TestForwarderSSRF_BlocksMetadataIP(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("169.254.169.254"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 169.254.169.254", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksRFC1918_10 — 10.0.0.1 private range.
func TestForwarderSSRF_BlocksRFC1918_10(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("10.0.0.1"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 10.0.0.1", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksRFC1918_172 — 172.16.0.1 private range.
func TestForwarderSSRF_BlocksRFC1918_172(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("172.16.0.1"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 172.16.0.1", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksRFC1918_192 — 192.168.1.1 private range.
func TestForwarderSSRF_BlocksRFC1918_192(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("192.168.1.1"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 192.168.1.1", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksCGNAT — 100.64.0.1 Tailscale/CGNAT range.
func TestForwarderSSRF_BlocksCGNAT(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("100.64.0.1"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 100.64.0.1", result.Status, result.Error)
	}
}

// TestForwarderSSRF_BlocksCGNAT_UpperEdge — 100.127.255.255 top of CGNAT.
func TestForwarderSSRF_BlocksCGNAT_UpperEdge(t *testing.T) {
	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("100.127.255.255"), guardedDialForTest())
	if !isSSRFBounce(result) {
		t.Errorf("status=%q error=%q; want ssrf bounce for 100.127.255.255", result.Status, result.Error)
	}
}

// TestNewQueueDefaultDialer_GuardsSSRF proves the PRODUCTION wiring, not just
// an injected guarded dialer: NewQueue with a nil DialMX (as DefaultQueueConfig
// / cmd/relay/main.go use it) must build the guarded default dialer, so the
// MAIN delivery queue — the member-submission path, not only the reply
// forwarder — bounces an internal-IP MX. Without ssrfguard.DialControl on the
// queue.go default dialer this fails: a member could point a recipient
// domain's MX at 127.0.0.1 and pivot through the relay (chainlink #1371).
func TestNewQueueDefaultDialer_GuardsSSRF(t *testing.T) {
	q := NewQueue(nil, QueueConfig{
		LookupMX: fakeMX("127.0.0.1"),
		// DialMX intentionally nil → exercises the production default dialer.
	})
	result := q.deliverFunc(context.Background(), forwarderSSRFEntry(), "atmos.email")
	if !isSSRFBounce(result) {
		t.Errorf("NewQueue default dialer must SSRF-bounce a 127.0.0.1 MX; got status=%q error=%q", result.Status, result.Error)
	}
}

// TestForwarderSSRF_AllowsPublicIP — a public IP must not be blocked by the
// guard. We inject a dialMX that records whether it was invoked (meaning the
// guard passed) and returns a connection-refused error, so we do not actually
// try to reach a real MTA.
func TestForwarderSSRF_AllowsPublicIP(t *testing.T) {
	dialReached := false
	dialFn := func(ctx context.Context, mxHost string) (net.Conn, error) {
		// Apply the guard first — for a public IP it must pass.
		d := net.Dialer{
			Timeout: defaultMXDialTimeout,
			Control: ssrfguard.DialControl,
		}
		dialReached = true
		// Verify guard does not block by checking DialControl directly.
		ip := net.ParseIP(mxHost)
		if ip == nil {
			t.Errorf("mxHost %q is not an IP literal in test", mxHost)
			return nil, errors.New("test: non-IP host")
		}
		if reason := ssrfguard.ClassifyUnsafeIP(ip); reason != "" {
			t.Errorf("ssrfguard blocked public IP %s: %s", mxHost, reason)
		}
		_ = d
		return nil, errors.New("simulated connection refused (not ssrf)")
	}

	result := deliverMessageWith(context.Background(), forwarderSSRFEntry(), "atmos.email",
		fakeMX("1.1.1.1"), dialFn)

	if !dialReached {
		t.Fatal("dial was never attempted; SSRF guard must have blocked public IP 1.1.1.1")
	}
	if result.Status == "bounced" && strings.Contains(result.Error, ssrfguard.ErrUnsafeAddress.Error()) {
		t.Errorf("public IP 1.1.1.1 was incorrectly blocked by SSRF guard: %s", result.Error)
	}
}
