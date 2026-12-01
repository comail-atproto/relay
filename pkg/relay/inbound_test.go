// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"context"
	"fmt"
	"net"
	gosmtp "net/smtp"
	"net/textproto"
	"sync"
	"testing"
	"time"
)

const testServerReadyTimeout = 3 * time.Second

// Keep the listener bound from allocation through serving.
func bindTestListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind loopback listener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func startInboundTestServer(t *testing.T, srv *InboundServer, ln net.Listener) (string, func()) {
	t.Helper()
	return startTestSMTP(t, ln, srv.ServeListener, srv.Close)
}

// SMTP readiness requires a greeting, not just a socket in the listen backlog.
// Register cleanup before probing so failed startup also joins the serve loop.
func startTestSMTP(t *testing.T, ln net.Listener, serve func(net.Listener) error, closeServer func() error) (string, func()) {
	t.Helper()
	addr := ln.Addr().String()
	serveErr := make(chan error, 1)
	done := make(chan struct{})
	go func() { defer close(done); serveErr <- serve(ln) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = closeServer()
			_ = ln.Close()
			select {
			case <-done:
			case <-time.After(testServerReadyTimeout):
				t.Errorf("SMTP server on %s did not stop", addr)
			}
		})
	}
	t.Cleanup(stop)
	if err := waitTestServerReady(addr, serveErr); err != nil {
		t.Fatalf("SMTP test server on %s: %v", addr, err)
	}
	return addr, stop
}

func waitTestServerReady(addr string, serveErr <-chan error) error {
	deadline := time.Now().Add(testServerReadyTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case err := <-serveErr:
			return fmt.Errorf("serve stopped before ready: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			err = conn.SetReadDeadline(deadline)
			if err == nil {
				_, _, err = textproto.NewReader(bufio.NewReader(conn)).ReadResponse(220)
			}
			_ = conn.Close()
			if err == nil {
				return nil
			}
		}
		lastErr = err
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("no SMTP greeting within %s: %w", testServerReadyTimeout, lastErr)
}

func testInboundServer(t *testing.T, onBounce BounceHandler, memberLookup MemberHashLookup) (string, func()) {
	t.Helper()

	ln := bindTestListener(t)
	srv := NewInboundServer(InboundConfig{
		ListenAddr: ln.Addr().String(),
		Domain:     "atmos.email",
	}, onBounce, memberLookup)

	return startInboundTestServer(t, srv, ln)
}

func TestInboundServerTimeouts(t *testing.T) {
	srv := NewInboundServer(InboundConfig{Domain: "relay.test"}, nil, nil)
	if srv.server.ReadTimeout != 60*time.Second {
		t.Errorf("read timeout = %v, want 60s", srv.server.ReadTimeout)
	}
	if srv.server.WriteTimeout != 60*time.Second {
		t.Errorf("write timeout = %v, want 60s", srv.server.WriteTimeout)
	}
}

func TestInboundAcceptsBounceAddress(t *testing.T) {
	var mu sync.Mutex
	var bounces []struct{ did, recipient, bounceType string }

	memberHash := MemberHashFromDID("did:plc:testmember")

	onBounce := func(ctx context.Context, memberDID, recipient, bounceType, status, details string) {
		mu.Lock()
		bounces = append(bounces, struct{ did, recipient, bounceType string }{memberDID, recipient, bounceType})
		mu.Unlock()
	}

	memberLookup := func(ctx context.Context, hash string) (string, bool) {
		if hash == memberHash {
			return "did:plc:testmember", true
		}
		return "", false
	}

	addr, cleanup := testInboundServer(t, onBounce, memberLookup)
	defer cleanup()

	recipientHash := RecipientHashFromAddr("user@example.com")
	verpAddr := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, recipientHash)

	// Send a DSN message to the VERP address
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n" +
		"From: mailer-daemon@mx.example.com\r\n" +
		"To: " + verpAddr + "\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Delivery failed.\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.example.com\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; user@example.com\r\n" +
		"Action: failed\r\n" +
		"Status: 5.1.1\r\n" +
		"Diagnostic-Code: smtp; 550 User unknown\r\n" +
		"\r\n" +
		"--b1--\r\n"

	err := gosmtp.SendMail(addr, nil, "mailer-daemon@mx.example.com", []string{verpAddr}, []byte(dsn))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	// Give time for async processing
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(bounces) != 1 {
		t.Fatalf("got %d bounces, want 1", len(bounces))
	}
	if bounces[0].did != "did:plc:testmember" {
		t.Errorf("did = %q, want did:plc:testmember", bounces[0].did)
	}
	if bounces[0].bounceType != "hard" {
		t.Errorf("bounceType = %q, want hard", bounces[0].bounceType)
	}
}

func TestInboundRejectsNonBounceAddress(t *testing.T) {
	addr, cleanup := testInboundServer(t, nil, nil)
	defer cleanup()

	err := gosmtp.SendMail(addr, nil, "spammer@evil.com", []string{"random@atmos.email"}, []byte("spam\r\n"))
	if err == nil {
		t.Fatal("expected rejection for non-bounce address")
	}
}

func TestInboundAcceptsPostmaster(t *testing.T) {
	addr, cleanup := testInboundServer(t, nil, nil)
	defer cleanup()

	// postmaster@ should be accepted per RFC 5321
	err := gosmtp.SendMail(addr, nil, "admin@example.com", []string{"postmaster@atmos.email"}, []byte("Subject: Test\r\n\r\nHi\r\n"))
	if err != nil {
		t.Fatalf("postmaster should be accepted: %v", err)
	}
}

func TestInboundAcceptsDMARCReportingMailbox(t *testing.T) {
	addr, cleanup := testInboundServer(t, nil, nil)
	defer cleanup()

	// dmarc@ is the legacy rua= target still published for the operator
	// domain. It must enter the same operator-mail path as postmaster@
	// instead of generating a hard bounce for an aggregate report.
	err := gosmtp.SendMail(addr, nil, "noreply-dmarc@example.com", []string{"dmarc@atmos.email"}, []byte("Subject: DMARC aggregate report\r\n\r\nreport\r\n"))
	if err != nil {
		t.Fatalf("dmarc reporting mailbox should be accepted: %v", err)
	}
}

func TestInboundUnknownMemberHash(t *testing.T) {
	var mu sync.Mutex
	var bounceCount int

	onBounce := func(ctx context.Context, memberDID, recipient, bounceType, status, details string) {
		mu.Lock()
		bounceCount++
		mu.Unlock()
	}

	// Lookup always returns not found
	memberLookup := func(ctx context.Context, hash string) (string, bool) {
		return "", false
	}

	addr, cleanup := testInboundServer(t, onBounce, memberLookup)
	defer cleanup()

	verpAddr := "bounces+unknown+hash@atmos.email"
	err := gosmtp.SendMail(addr, nil, "mailer-daemon@mx.example.com", []string{verpAddr}, []byte("Subject: Bounce\r\n\r\nBounce\r\n"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if bounceCount != 0 {
		t.Errorf("bounceCount = %d, want 0 (unknown member should be skipped)", bounceCount)
	}
}

func TestInboundNonDSNTreatedAsHardBounce(t *testing.T) {
	var mu sync.Mutex
	var bounces []struct{ bounceType, details string }

	memberHash := MemberHashFromDID("did:plc:nondsntest")

	onBounce := func(ctx context.Context, memberDID, recipient, bounceType, status, details string) {
		mu.Lock()
		bounces = append(bounces, struct{ bounceType, details string }{bounceType, details})
		mu.Unlock()
	}

	memberLookup := func(ctx context.Context, hash string) (string, bool) {
		if hash == memberHash {
			return "did:plc:nondsntest", true
		}
		return "", false
	}

	addr, cleanup := testInboundServer(t, onBounce, memberLookup)
	defer cleanup()

	recipientHash := RecipientHashFromAddr("user@example.com")
	verpAddr := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, recipientHash)

	// Send a plain text message (not a DSN) to the bounce address
	msg := "From: postmaster@mx.example.com\r\nSubject: Mail delivery failed\r\n\r\nYour message could not be delivered.\r\n"
	err := gosmtp.SendMail(addr, nil, "postmaster@mx.example.com", []string{verpAddr}, []byte(msg))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(bounces) != 1 {
		t.Fatalf("got %d bounces, want 1", len(bounces))
	}
	if bounces[0].bounceType != "hard" {
		t.Errorf("bounceType = %q, want hard (non-DSN should be treated as hard bounce)", bounces[0].bounceType)
	}
}

// --- VERP Hash helpers ---

func TestMemberHashFromDID(t *testing.T) {
	h1 := MemberHashFromDID("did:plc:abc")
	h2 := MemberHashFromDID("did:plc:abc")
	if h1 != h2 {
		t.Error("same DID should produce same hash")
	}

	h3 := MemberHashFromDID("did:plc:xyz")
	if h1 == h3 {
		t.Error("different DIDs should produce different hashes")
	}

	if len(h1) != 16 {
		t.Errorf("hash length = %d, want 16 (8 bytes hex)", len(h1))
	}
}

func TestVERPRoundtrip(t *testing.T) {
	// Verify that the hash used in VERPReturnPath matches MemberHashFromDID
	did := "did:plc:roundtrip"
	recipient := "user@gmail.com"
	domain := "atmos.email"

	verp := VERPReturnPath(did, recipient, domain)
	memberHash, recipientHash, ok := ParseVERPBounce(verp)
	if !ok {
		t.Fatalf("ParseVERPBounce failed on %q", verp)
	}

	expectedMemberHash := MemberHashFromDID(did)
	if memberHash != expectedMemberHash {
		t.Errorf("memberHash = %q, want %q", memberHash, expectedMemberHash)
	}

	expectedRecipientHash := RecipientHashFromAddr(recipient)
	if recipientHash != expectedRecipientHash {
		t.Errorf("recipientHash = %q, want %q", recipientHash, expectedRecipientHash)
	}
}

// --- Reply-forwarding tests ---

// recordingForwarder captures forward calls so tests can assert behavior.
type recordingForwarder struct {
	mu             sync.Mutex
	calls          []recordingForwardCall
	err            error
	errorsByTarget map[string]error
}

type recordingForwardCall struct {
	origFrom  string
	to        string
	bodyBytes int
}

func (r *recordingForwarder) Forward(ctx context.Context, origFrom, to string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, recordingForwardCall{origFrom, to, len(data)})
	if err := r.errorsByTarget[to]; err != nil {
		return err
	}
	return r.err
}

func (r *recordingForwarder) lastCall() *recordingForwardCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) == 0 {
		return nil
	}
	c := r.calls[len(r.calls)-1]
	return &c
}

func (r *recordingForwarder) callsSnapshot() []recordingForwardCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordingForwardCall(nil), r.calls...)
}

// TestInboundServerReadinessFailsClosed proves the shared start helper reports
// a server that stops serving instead of returning a dead address. Without
// this, a failed bind (or a port stolen after a reserve-close) leaves the
// caller dialing nothing and failing later with an opaque connection error.
func TestInboundServerReadinessFailsClosed(t *testing.T) {
	ln := bindTestListener(t)
	addr := ln.Addr().String()
	// Closing the listener before Serve mirrors a server whose accept loop can
	// never come up; ServeListener returns immediately.
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	srv := NewInboundServer(InboundConfig{ListenAddr: addr, Domain: "atmos.email"}, nil, nil)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ServeListener(ln) }()

	if err := waitTestServerReady(addr, serveErr); err == nil {
		t.Fatal("waitTestServerReady returned nil for a server that never accepted a connection")
	}
}

// testInboundServerWithForwarding spins up an InboundServer with the
// reply-forwarding path wired to a recordingForwarder.
func testInboundServerWithForwarding(
	t *testing.T,
	memberDomains map[string]string, // domain -> forward_to (empty => 550)
) (addr string, forwarder *recordingForwarder, closer func()) {
	t.Helper()

	ln := bindTestListener(t)
	addr = ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	forwarder = &recordingForwarder{}
	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	domainLookup := func(ctx context.Context, domain string) (string, bool) {
		ft, ok := memberDomains[domain]
		return ft, ok
	}
	srv.SetReplyForwarding(domainLookup, forwarder, srs)
	// Operator forwarding off by default — tests opt in via
	// testInboundServerWithOperatorForward below.

	_, closer = startInboundTestServer(t, srv, ln)
	return addr, forwarder, closer
}

func TestInbound_ForwardsMailForMemberDomainWithForwardTo(t *testing.T) {
	addr, fwd, closer := testInboundServerWithForwarding(t, map[string]string{
		"comail.org": "real@gmail.com",
	})
	defer closer()

	err := gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{"hello@comail.org"},
		[]byte("Subject: hi\r\n\r\nbody"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call")
	}
	if call.to != "real@gmail.com" {
		t.Errorf("forward target: got %q want real@gmail.com", call.to)
	}
	if call.origFrom != "person@gmail.com" {
		t.Errorf("orig from: got %q want person@gmail.com", call.origFrom)
	}
	if call.bodyBytes == 0 {
		t.Error("forwarded body should be non-empty")
	}
}

func TestInbound_RejectsDomainWithoutForwardTo(t *testing.T) {
	// Registered but no forward_to configured → 550 (not a silent drop).
	addr, fwd, closer := testInboundServerWithForwarding(t, map[string]string{
		"comail.org": "", // empty == disabled
	})
	defer closer()

	err := gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{"hello@comail.org"},
		[]byte("Subject: hi\r\n\r\nbody"))
	if err == nil {
		t.Fatal("expected 550 rejection, got nil")
	}
	if fwd.lastCall() != nil {
		t.Error("forward must not be called when forward_to is empty")
	}
}

func TestInbound_RejectsUnregisteredMemberDomain(t *testing.T) {
	addr, fwd, closer := testInboundServerWithForwarding(t, map[string]string{})
	defer closer()

	err := gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{"hello@unknown.example"},
		[]byte("Subject: hi\r\n\r\nbody"))
	if err == nil {
		t.Fatal("expected 550 for unregistered domain")
	}
	if fwd.lastCall() != nil {
		t.Error("forward must not be called for unregistered domain")
	}
}

func TestInbound_BounceStillWorksWithForwardingEnabled(t *testing.T) {
	// VERP bounce path must coexist with reply forwarding.
	memberHash := MemberHashFromDID("did:plc:coexist")
	memberLookup := func(ctx context.Context, h string) (string, bool) {
		if h == memberHash {
			return "did:plc:coexist", true
		}
		return "", false
	}

	var bounceCalled bool
	var mu sync.Mutex
	onBounce := func(ctx context.Context, did, recipient, bType, status, details string) {
		mu.Lock()
		bounceCalled = true
		mu.Unlock()
	}

	ln := bindTestListener(t)

	srv := NewInboundServer(InboundConfig{ListenAddr: ln.Addr().String(), Domain: "atmos.email"}, onBounce, memberLookup)
	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	srv.SetReplyForwarding(
		func(ctx context.Context, d string) (string, bool) { return "", false },
		&recordingForwarder{},
		srs,
	)
	addr, stop := startInboundTestServer(t, srv, ln)
	defer stop()

	recipientHash := RecipientHashFromAddr("user@example.com")
	verpAddr := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, recipientHash)

	err := gosmtp.SendMail(addr, nil, "MAILER-DAEMON@example.com",
		[]string{verpAddr},
		[]byte("Content-Type: text/plain\r\n\r\nnon-DSN bounce\r\n"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	// Bounce processing happens in a goroutine — small wait.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		called := bounceCalled
		mu.Unlock()
		if called {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("bounce callback not invoked within 1s")
}

func TestInbound_SRSBounceRoundTripsToOriginalSender(t *testing.T) {
	// Ensures SRS0 addresses are recognised as bounces (not treated as
	// unknown users) so bounces of forwarded mail are accepted.
	addr, fwd, closer := testInboundServerWithForwarding(t, map[string]string{})
	defer closer()

	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	srsAddr, err := srs.Rewrite("original@external.com")
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}

	err = gosmtp.SendMail(addr, nil, "MAILER-DAEMON@example.com",
		[]string{srsAddr},
		[]byte("Content-Type: multipart/report\r\n\r\nDSN body\r\n"))
	if err != nil {
		t.Fatalf("SendMail to SRS0 addr: %v", err)
	}
	// No forwarding; SRS bounces are logged only.
	if fwd.lastCall() != nil {
		t.Error("SRS bounce must not trigger reply forwarding")
	}
}

// testInboundServerWithOperatorForward wires a bare inbound server with
// operator-mail forwarding enabled to a recordingForwarder. No
// reply-forwarding path; we want to exercise the operator branch
// directly so the test doesn't depend on member_domain resolution.
func testInboundServerWithOperatorForward(t *testing.T, operatorForwardTo string) (string, *recordingForwarder, func()) {
	t.Helper()
	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })
	fwd := &recordingForwarder{}
	srv.SetOperatorForwarding(fwd, operatorForwardTo)

	_, stop := startInboundTestServer(t, srv, ln)
	return addr, fwd, stop
}

func TestInbound_OperatorForward_DeliversPostmasterMail(t *testing.T) {
	addr, fwd, closer := testInboundServerWithOperatorForward(t, "ops@elsewhere.example")
	defer closer()

	err := gosmtp.SendMail(addr, nil, "snds-authorization@outlook.com",
		[]string{"postmaster@atmos.email"},
		[]byte("Subject: Authorize IP\r\n\r\nclick https://sendersupport/...\r\n"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected forward call for postmaster mail")
	}
	if call.to != "ops@elsewhere.example" {
		t.Errorf("forward target: got %q want ops@elsewhere.example", call.to)
	}
	if call.origFrom != "snds-authorization@outlook.com" {
		t.Errorf("envelope from must be preserved end-to-end: got %q", call.origFrom)
	}
	if call.bodyBytes == 0 {
		t.Error("body must be forwarded verbatim")
	}
}

func TestInbound_OperatorForward_DeliversDMARCReportingMail(t *testing.T) {
	addr, fwd, closer := testInboundServerWithOperatorForward(t, "ops@elsewhere.example")
	defer closer()

	err := gosmtp.SendMail(addr, nil, "noreply-dmarc@example.com",
		[]string{"dmarc@atmos.email"},
		dmarcReportInlineCRLF)
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected forward call for DMARC reporting mail")
	}
	if call.to != "ops@elsewhere.example" {
		t.Errorf("forward target: got %q want ops@elsewhere.example", call.to)
	}
	if call.origFrom != "noreply-dmarc@example.com" {
		t.Errorf("envelope from must be preserved end-to-end: got %q", call.origFrom)
	}
}

func TestInbound_OperatorForward_DeliversTLSReportingMail(t *testing.T) {
	addr, fwd, closer := testInboundServerWithOperatorForward(t, "ops@elsewhere.example")
	defer closer()

	err := gosmtp.SendMail(addr, nil, "tls-reporting@example.com",
		[]string{"tls-reports@atmos.email"},
		[]byte("Subject: TLS aggregate report\r\nContent-Type: application/tlsrpt+json\r\n\r\n{\"organization-name\":\"Example\"}\r\n"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}

	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected forward call for TLS reporting mail")
	}
	if call.to != "ops@elsewhere.example" {
		t.Errorf("forward target: got %q want ops@elsewhere.example", call.to)
	}
	if call.origFrom != "tls-reporting@example.com" {
		t.Errorf("envelope from must be preserved end-to-end: got %q", call.origFrom)
	}
}

func TestInbound_OperatorForward_DisabledPreservesAcceptAndDrop(t *testing.T) {
	// Empty forwardTo → accept + log + drop, no forward call.
	addr, fwd, closer := testInboundServerWithOperatorForward(t, "")
	defer closer()

	err := gosmtp.SendMail(addr, nil, "anyone@example.com",
		[]string{"postmaster@atmos.email"},
		[]byte("Subject: test\r\n\r\nhi\r\n"))
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	if fwd.lastCall() != nil {
		t.Error("operator forward must not fire when forwardTo is empty")
	}
}

func TestInboundServerReadinessRequiresGreeting(t *testing.T) {
	ln := bindTestListener(t)
	t.Cleanup(func() { _ = ln.Close() })
	// A bound socket can accept TCP connections before an SMTP server serves it.
	if err := waitTestServerReady(ln.Addr().String(), make(chan error)); err == nil {
		t.Fatal("a bound listener without an SMTP greeting was reported ready")
	}
}
