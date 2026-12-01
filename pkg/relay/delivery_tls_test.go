// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Opportunistic-TLS behavior of the direct-MX deliver path (chainlink
// #1659).
//
// Background: the 2026-04-15 industry distrust of DigiCert Global Root
// CA (G1) left Microsoft's *.protection.outlook.com MXs serving chains
// the relay's CA bundle no longer accepts. The old deliverToMX claimed
// to "continue without TLS" when StartTLS failed, but net/smtp swaps
// the connection to the TLS wrapper BEFORE the handshake resolves, so
// after a verification failure the session was poisoned and MAIL FROM
// returned the same TLS error — effectively fail-closed certificate
// verification, which no production MTA does (RFC 7435).
//
// The contract pinned here:
//
//  1. An MX offering STARTTLS with an UNVERIFIABLE cert must still get
//     the message, over TLS, with outcome "unverified". (This is the
//     Microsoft-MX case that dead-lettered newsletter welcomes.)
//  2. An MX whose cert verifies → outcome "verified".
//  3. An MX not offering STARTTLS at all → plaintext, outcome
//     "not_offered" (unchanged legacy behavior).
//  4. A hard TLS handshake failure (no protocol overlap, broken TLS
//     stack) → an explicit deferred error mentioning STARTTLS, outcome
//     "handshake_failed". Never a silent continue on a poisoned
//     session, and never a plaintext downgrade.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// startFakeMTATLS is startFakeMTA with a TLS config installed so the
// server advertises STARTTLS. The cert is the package test helper's
// self-signed one — unverifiable against system roots by construction,
// which is exactly the shape of the Microsoft-MX incident.
func startFakeMTATLS(t *testing.T, tlsCfg *tls.Config) (*fakeMTA, string, func()) {
	t.Helper()

	mta := &fakeMTA{}
	srv := smtp.NewServer(mta)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	srv.Addr = addr
	srv.Domain = "fake-mta.test"
	srv.ReadTimeout = 5 * time.Second
	srv.WriteTimeout = 5 * time.Second
	srv.TLSConfig = tlsCfg
	addr, stop := startTestSMTP(t, ln, srv.Serve, srv.Close)
	return mta, addr, stop
}

// dialTo returns a dialMX seam that ignores the MX hostname and dials
// the given test-server addr.
func dialTo(addr string) func(ctx context.Context, mxHost string) (net.Conn, error) {
	return func(ctx context.Context, mxHost string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "tcp", addr)
	}
}

// TestDeliverToMX_UnverifiableCertStillDelivers is the incident
// reproduction: STARTTLS offered, cert does NOT verify (self-signed),
// delivery MUST succeed over the encrypted channel. Before the fix this
// failed with "MAIL FROM: tls: failed to verify certificate: x509:
// certificate signed by unknown authority" — the poisoned-session bug.
func TestDeliverToMX_UnverifiableCertStillDelivers(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}
	mta, addr, cleanup := startFakeMTATLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer cleanup()

	code, tlsOutcome, err := deliverToMX(
		context.Background(),
		"fake-mta.test", "bounces+abc@relay.test", "bob@example.org",
		[]byte("Subject: opportunistic\r\n\r\nbody\r\n"),
		"relay.test",
		dialTo(addr),
	)
	if err != nil {
		t.Fatalf("deliverToMX with unverifiable cert: %v (want successful opportunistic-TLS delivery)", err)
	}
	if code != 250 {
		t.Errorf("code = %d, want 250", code)
	}
	if tlsOutcome != tlsOutcomeUnverified {
		t.Errorf("tlsOutcome = %q, want %q", tlsOutcome, tlsOutcomeUnverified)
	}

	mta.mu.Lock()
	captured := len(mta.receivedMessages)
	mta.mu.Unlock()
	if captured != 1 {
		t.Errorf("fake MTA captured %d messages, want 1", captured)
	}
}

// TestDeliverToMX_VerifiedCert pins the "verified" outcome via the
// mxTLSVerifyRoots test seam: trust the self-signed cert as a root and
// the observability verifier must report verified.
func TestDeliverToMX_VerifiedCert(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	mxTLSVerifyRoots = roots
	defer func() { mxTLSVerifyRoots = nil }()

	mta, addr, cleanup := startFakeMTATLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer cleanup()

	// generateTestCert's SANs are localhost/127.0.0.1 — use a matching
	// mxHost so hostname verification passes against the trusted root.
	code, tlsOutcome, err := deliverToMX(
		context.Background(),
		"localhost", "bounces+abc@relay.test", "bob@example.org",
		[]byte("Subject: verified\r\n\r\nbody\r\n"),
		"relay.test",
		dialTo(addr),
	)
	if err != nil {
		t.Fatalf("deliverToMX with verifiable cert: %v", err)
	}
	if code != 250 {
		t.Errorf("code = %d, want 250", code)
	}
	if tlsOutcome != tlsOutcomeVerified {
		t.Errorf("tlsOutcome = %q, want %q", tlsOutcome, tlsOutcomeVerified)
	}

	mta.mu.Lock()
	captured := len(mta.receivedMessages)
	mta.mu.Unlock()
	if captured != 1 {
		t.Errorf("fake MTA captured %d messages, want 1", captured)
	}
}

// TestDeliverToMX_NoSTARTTLSStillDelivers pins the legacy plaintext
// path: an MX not offering STARTTLS gets the message in the clear with
// outcome "not_offered". (Plaintext fallback for non-TLS MXs is
// unchanged — the fix only removes the fail-closed verification.)
func TestDeliverToMX_NoSTARTTLSStillDelivers(t *testing.T) {
	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	code, tlsOutcome, err := deliverToMX(
		context.Background(),
		"fake-mta.test", "bounces+abc@relay.test", "bob@example.org",
		[]byte("Subject: plaintext\r\n\r\nbody\r\n"),
		"relay.test",
		dialTo(addr),
	)
	if err != nil {
		t.Fatalf("deliverToMX without STARTTLS: %v", err)
	}
	if code != 250 {
		t.Errorf("code = %d, want 250", code)
	}
	if tlsOutcome != tlsOutcomeNotOffered {
		t.Errorf("tlsOutcome = %q, want %q", tlsOutcome, tlsOutcomeNotOffered)
	}

	mta.mu.Lock()
	captured := len(mta.receivedMessages)
	mta.mu.Unlock()
	if captured != 1 {
		t.Errorf("fake MTA captured %d messages, want 1", captured)
	}
}

// TestDeliverToMX_HandshakeFailureDefers pins the hard-failure branch:
// when the TLS handshake itself cannot complete (here: the server maxes
// out at TLS 1.0, below our 1.2 floor), the attempt must return an
// explicit error — deferred, retried later — rather than continuing on
// the poisoned session or downgrading to plaintext.
func TestDeliverToMX_HandshakeFailureDefers(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}
	mta, addr, cleanup := startFakeMTATLS(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
	})
	defer cleanup()

	_, tlsOutcome, err := deliverToMX(
		context.Background(),
		"fake-mta.test", "bounces+abc@relay.test", "bob@example.org",
		[]byte("Subject: handshake-fail\r\n\r\nbody\r\n"),
		"relay.test",
		dialTo(addr),
	)
	if err == nil {
		t.Fatal("deliverToMX with impossible handshake: got nil error, want explicit deferral")
	}
	if !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("error = %q, want mention of STARTTLS", err)
	}
	if tlsOutcome != tlsOutcomeHandshakeFailed {
		t.Errorf("tlsOutcome = %q, want %q", tlsOutcome, tlsOutcomeHandshakeFailed)
	}

	mta.mu.Lock()
	captured := len(mta.receivedMessages)
	mta.mu.Unlock()
	if captured != 0 {
		t.Errorf("fake MTA captured %d messages, want 0 (nothing may be sent after a failed handshake)", captured)
	}
}

// TestDeliverMessageWith_TLSOutcomeOnResult pins that the TLS outcome
// of the winning MX attempt is surfaced on DeliveryResult, where the
// queue worker records it into the
// atmosphere_relay_delivery_tls_total metric the alerter watches.
func TestDeliverMessageWith_TLSOutcomeOnResult(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}
	_, addr, cleanup := startFakeMTATLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer cleanup()

	entry := &QueueEntry{
		ID:   1,
		From: "bounces+abc@relay.test",
		To:   NewRecipientFromEmail("bob@example.org"),
		Data: []byte("Subject: outcome\r\n\r\nbody\r\n"),
	}
	result := deliverMessageWith(
		context.Background(), entry, "relay.test",
		func(ctx context.Context, domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "fake-mta.test", Pref: 0}}, nil
		},
		dialTo(addr),
	)
	if result.Status != "sent" {
		t.Fatalf("Status = %q (Error=%q), want sent", result.Status, result.Error)
	}
	if result.TLSOutcome != tlsOutcomeUnverified {
		t.Errorf("TLSOutcome = %q, want %q", result.TLSOutcome, tlsOutcomeUnverified)
	}
}

// TestQueue_RecordsTLSOutcomeMetric pins the metric wiring end-to-end:
// a queue delivery over unverifiable STARTTLS increments
// atmosphere_relay_delivery_tls_total{outcome="unverified"}.
func TestQueue_RecordsTLSOutcomeMetric(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatalf("generateTestCert: %v", err)
	}
	_, addr, cleanup := startFakeMTATLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer cleanup()

	var (
		results []DeliveryResult
		mu      sync.Mutex
	)
	cfg := QueueConfig{
		MaxSize:         8,
		MaxRetries:      1,
		RetryBackoffs:   []time.Duration{10 * time.Millisecond},
		Workers:         1,
		DeliveryTimeout: 5 * time.Second,
		RelayDomain:     "relay.test",
		LookupMX: func(ctx context.Context, domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "fake-mta.test", Pref: 0}}, nil
		},
		DialMX: dialTo(addr),
	}
	q := NewQueue(func(r DeliveryResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}, cfg)

	metrics := NewMetrics(prometheus.NewRegistry())
	q.SetMetrics(metrics)

	if err := q.Enqueue(&QueueEntry{
		ID:   1,
		From: "bounces+abc@relay.test",
		To:   NewRecipientFromEmail("bob@example.org"),
		Data: []byte("Subject: metric\r\n\r\nbody\r\n"),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	runQueueOnce(t, q, &results, &mu)

	mu.Lock()
	n := len(results)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("delivery results: got %d, want 1", n)
	}
	if got := testutil.ToFloat64(metrics.DeliveryTLS.WithLabelValues(tlsOutcomeUnverified)); got != 1 {
		t.Errorf("delivery_tls_total{outcome=unverified} = %v, want 1", got)
	}
}
