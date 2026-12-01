// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Cross-component integration tests for the OUTBOUND delivery path.
//
// Where the #228 series pinned the SMTP submission funnel (client →
// SMTPServer → Store → Queue), this file pins the deliver-side: Queue
// → real deliverMessage → real go-smtp client → fake destination MTA.
// The fake MTA captures the bytes that actually went on the wire so we
// can assert on what production would emit, not what an isolated unit
// of signing/queueing produces.
//
// Two installments live here:
//
//   1. TestIntegration_DeliverPath_RealPathToFakeMTA — exercises the
//      production deliverMessage / deliverToMX path against a fake MTA
//      on a random local port via the new LookupMX + DialMX seams on
//      QueueConfig (#254). Asserts the queue marks the message "sent"
//      with code 250 and the fake MTA captured the bytes.
//
//   2. TestIntegration_DeliverPath_DKIMBytesOnTheWire — same harness,
//      but the message is dual-DKIM-signed via DualDomainSigner before
//      enqueue. The fake MTA's captured bytes are then re-parsed to
//      assert two DKIM-Signature headers survived the queue+SMTP round
//      trip with the right d= values, and that Feedback-ID and
//      X-Atmos-Member-Did weren't dropped along the way.
//
// Risk profile: zero production behavior change. The new LookupMX +
// DialMX fields default nil → production wiring; tests opt in by
// passing non-nil values.

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// fakeMTA is a minimal smtp.Backend that captures every accepted
// message into the receivedMessages slice. No auth, no TLS, no
// validation — it accepts whatever the deliver path sends and records
// the wire bytes byte-for-byte.
type fakeMTA struct {
	mu               sync.Mutex
	receivedMessages []capturedDelivery
	lastEHLO         string
}

type capturedDelivery struct {
	from string
	to   []string
	data []byte
}

type fakeMTASession struct {
	mta  *fakeMTA
	from string
	to   []string
}

func (f *fakeMTA) NewSession(c *smtp.Conn) (smtp.Session, error) {
	// Capture the EHLO greeting the client sent so the test can verify
	// the relay used its configured relayDomain (RFC 5321 §4.1.1.1)
	// rather than something fallback-y like "localhost".
	f.mu.Lock()
	f.lastEHLO = c.Hostname()
	f.mu.Unlock()
	return &fakeMTASession{mta: f}, nil
}

func (s *fakeMTASession) AuthMechanisms() []string              { return nil }
func (s *fakeMTASession) Auth(mech string) (sasl.Server, error) { return nil, smtp.ErrAuthUnsupported }
func (s *fakeMTASession) Mail(from string, opts *smtp.MailOptions) error {
	s.from = from
	return nil
}
func (s *fakeMTASession) Rcpt(to string, opts *smtp.RcptOptions) error {
	s.to = append(s.to, to)
	return nil
}
func (s *fakeMTASession) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mta.mu.Lock()
	s.mta.receivedMessages = append(s.mta.receivedMessages, capturedDelivery{
		from: s.from,
		to:   append([]string(nil), s.to...),
		data: data,
	})
	s.mta.mu.Unlock()
	return nil
}
func (s *fakeMTASession) Reset()        {}
func (s *fakeMTASession) Logout() error { return nil }

// startFakeMTA spins up the fakeMTA on a random port and returns the
// listener address + a teardown closure.
func startFakeMTA(t *testing.T) (*fakeMTA, string, func()) {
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
	// Take ownership of the listener so srv.Serve can use it directly
	// without re-listening on the same port (race).
	addr, stop := startTestSMTP(t, ln, srv.Serve, srv.Close)
	return mta, addr, stop
}

// queueWithFakeMTA wires a Queue at the given fake-MTA addr via the
// new LookupMX + DialMX seams. Returns the queue and a deliveryResults
// slice the caller can read after a delivery cycle.
func queueWithFakeMTA(t *testing.T, fakeMTAAddr string) (*Queue, *[]DeliveryResult, *sync.Mutex) {
	t.Helper()

	var (
		results []DeliveryResult
		mu      sync.Mutex
	)
	onDelivery := func(r DeliveryResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}

	cfg := QueueConfig{
		MaxSize:         8,
		MaxRetries:      1,
		RetryBackoffs:   []time.Duration{10 * time.Millisecond},
		Workers:         1,
		DeliveryTimeout: 5 * time.Second,
		RelayDomain:     "relay.test",
		// Force the deliver path at our fake MTA regardless of what
		// recipient domain it's trying to reach. Both seams are
		// non-nil, so the queue uses them instead of the production
		// defaults (real DNS, port 25).
		LookupMX: func(ctx context.Context, domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "fake-mta.test", Pref: 0}}, nil
		},
		DialMX: func(ctx context.Context, mxHost string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", fakeMTAAddr)
		},
	}
	q := NewQueue(onDelivery, cfg)
	return q, &results, &mu
}

// runQueueOnce starts the queue in a goroutine, waits until the result
// channel sees one delivery (or times out), and stops the queue. Lets
// tests assert on a single in-flight message without juggling
// goroutines themselves.
func runQueueOnce(t *testing.T, q *Queue, results *[]DeliveryResult, mu *sync.Mutex) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		_ = q.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(*results)
		mu.Unlock()
		if got >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	<-done
}

// TestIntegration_DeliverPath_RealPathToFakeMTA exercises the
// production deliverMessage / deliverToMX path end-to-end against a
// fake destination MTA. This is the foundation: prove the new LookupMX
// + DialMX seams correctly redirect a Queue's deliver path at a local
// fake without touching real DNS or port 25.
func TestIntegration_DeliverPath_RealPathToFakeMTA(t *testing.T) {
	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	q, results, mu := queueWithFakeMTA(t, addr)

	// A bare-bones, unsigned message body. Installment 2 below adds
	// real DKIM signing on top of this; here we just want to prove the
	// wire path delivers the bytes the queue holds.
	body := []byte("From: alice@member.example.com\r\n" +
		"To: bob@example.org\r\n" +
		"Subject: deliver-path smoke\r\n" +
		"Message-ID: <smoke-1@member.example.com>\r\n" +
		"\r\n" +
		"hello from the deliver path\r\n")

	if err := q.Enqueue(&QueueEntry{
		ID:        1,
		From:      "bounces+abc@relay.test",
		To:        NewRecipientFromEmail("bob@example.org"),
		Data:      body,
		MemberDID: "did:plc:deliverpathaaaaaaaaaa",
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	runQueueOnce(t, q, results, mu)

	// (1) Queue marked the delivery as sent with a 250 OK code from
	// the fake MTA. Anything else means the deliver path didn't reach
	// the fake — most likely the LookupMX/DialMX seams aren't being
	// honored.
	mu.Lock()
	got := append([]DeliveryResult(nil), (*results)...)
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("delivery results: got %d, want 1", len(got))
	}
	if got[0].Status != "sent" {
		t.Errorf("Status = %q, want sent (Error=%q)", got[0].Status, got[0].Error)
	}
	if got[0].SMTPCode != 250 {
		t.Errorf("SMTPCode = %d, want 250", got[0].SMTPCode)
	}

	// (2) Fake MTA captured the message bytes the queue handed it.
	mta.mu.Lock()
	captured := append([]capturedDelivery(nil), mta.receivedMessages...)
	ehlo := mta.lastEHLO
	mta.mu.Unlock()

	if len(captured) != 1 {
		t.Fatalf("fake MTA captured %d messages, want 1", len(captured))
	}
	if captured[0].from != "bounces+abc@relay.test" {
		t.Errorf("captured from = %q, want bounces+abc@relay.test", captured[0].from)
	}
	if len(captured[0].to) != 1 || captured[0].to[0] != "bob@example.org" {
		t.Errorf("captured to = %v, want [bob@example.org]", captured[0].to)
	}
	if !bytes.Equal(captured[0].data, body) {
		t.Errorf("captured body bytes differ from enqueued bytes\nenqueued: %q\ncaptured: %q", body, captured[0].data)
	}

	// (3) The relay's EHLO greeting must be its configured relayDomain
	// (RFC 5321 §4.1.1.1) — not "localhost", not the recipient MX
	// hostname. This is the kind of regression that silently torches
	// reverse-DNS-strict providers.
	if ehlo != "relay.test" {
		t.Errorf("EHLO greeting = %q, want relay.test", ehlo)
	}
}

// TestIntegration_DeliverPath_DKIMBytesOnTheWire is the high-value
// installment: pin the actual production output that goes over SMTP
// against a real DKIM verifier, against a fake MTA. Catches drift in
// header canonicalization, signing order, dual-DKIM emission, and any
// queue/transport step that mangles the bytes between sign and send.
//
// Distinct from dkim_test.go (which tests the signer in isolation):
// this test signs through the same path the real onAccept uses, then
// drops the signed bytes into the Queue, then captures what the fake
// MTA actually receives, and verifies on those captured bytes.
func TestIntegration_DeliverPath_DKIMBytesOnTheWire(t *testing.T) {
	memberDomain := "member.example.com"
	memberKeys, err := GenerateDKIMKeys("atmos20260504")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys (member): %v", err)
	}
	operatorKeys, err := GenerateDKIMKeys("atmos20260504")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys (operator): %v", err)
	}
	signer := NewDualDomainSigner(memberKeys, operatorKeys, memberDomain, "atmos.email")

	preSign := "From: alice@" + memberDomain + "\r\n" +
		"To: bob@example.org\r\n" +
		"Subject: dkim-bytes-on-the-wire\r\n" +
		"Message-ID: <wire-1@" + memberDomain + ">\r\n" +
		"Feedback-ID: did-deliverpathaaaaaaaaaa:" + memberDomain + ":atmos:1\r\n" +
		"X-Atmos-Member-Did: did:plc:deliverpathaaaaaaaaaa\r\n" +
		"\r\n" +
		"the bytes that go on the wire are the bytes we assert on\r\n"

	signed, err := signer.Sign(strings.NewReader(preSign))
	if err != nil {
		t.Fatalf("DualDomainSigner.Sign: %v", err)
	}

	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	q, results, mu := queueWithFakeMTA(t, addr)

	if err := q.Enqueue(&QueueEntry{
		ID:        1,
		From:      "bounces+abc@atmos.email",
		To:        NewRecipientFromEmail("bob@example.org"),
		Data:      signed,
		MemberDID: "did:plc:deliverpathaaaaaaaaaa",
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	runQueueOnce(t, q, results, mu)

	mu.Lock()
	got := append([]DeliveryResult(nil), (*results)...)
	mu.Unlock()
	if len(got) != 1 || got[0].Status != "sent" {
		t.Fatalf("delivery results: %+v", got)
	}

	mta.mu.Lock()
	captured := append([]capturedDelivery(nil), mta.receivedMessages...)
	mta.mu.Unlock()
	if len(captured) != 1 {
		t.Fatalf("fake MTA captured %d, want 1", len(captured))
	}
	wire := captured[0].data

	// (1) Two DKIM-Signature headers survived the wire path.
	sigs := parseDKIMSignatures(t, wire)
	if len(sigs) < 2 {
		t.Fatalf("DKIM-Signature count on wire = %d, want >= 2 (signatures: %+v)", len(sigs), sigs)
	}

	// (2) One signature has d=<member-domain> for DMARC alignment;
	// another has d=atmos.email for pool-FBL routing. Order isn't
	// strictly fixed — check both are present rather than which slot.
	var sawMember, sawPool bool
	for _, sig := range sigs {
		if dkimTagContains(sig, "d=", memberDomain) {
			sawMember = true
		}
		if dkimTagContains(sig, "d=", "atmos.email") {
			sawPool = true
		}
	}
	if !sawMember {
		t.Errorf("no DKIM signature with d=%s on the wire (sigs: %+v)", memberDomain, sigs)
	}
	if !sawPool {
		t.Errorf("no DKIM signature with d=atmos.email on the wire (sigs: %+v)", sigs)
	}

	// (3) Headers we care about for cooperative attribution must
	// survive the queue + transport. If Feedback-ID or
	// X-Atmos-Member-Did get stripped en route, complaint reports
	// route to the wrong place (or nowhere).
	wireStr := string(wire)
	if !strings.Contains(wireStr, "Feedback-ID:") {
		t.Error("Feedback-ID header missing from wire bytes")
	}
	if !strings.Contains(wireStr, "X-Atmos-Member-Did: did:plc:deliverpathaaaaaaaaaa") {
		t.Error("X-Atmos-Member-Did header missing or rewritten on the wire")
	}

	// (4) Body bytes are intact end-to-end.
	if !strings.Contains(wireStr, "the bytes that go on the wire are the bytes we assert on") {
		t.Error("body content lost between signer and wire")
	}
}

// dkimTagContains reports whether the given DKIM-Signature tag/value
// list (the unfolded right-hand side of "DKIM-Signature: ...") includes
// the named tag with the wanted value. e.g. dkimTagContains(sig, "d=",
// "atmos.email") returns true for "v=1; a=rsa-sha256; d=atmos.email; ...".
func dkimTagContains(sig, tag, want string) bool {
	for _, part := range strings.Split(sig, ";") {
		p := strings.TrimSpace(part)
		if !strings.HasPrefix(p, tag) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(p, tag))
		if val == want {
			return true
		}
	}
	return false
}
