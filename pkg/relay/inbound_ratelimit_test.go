// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"net"
	gosmtp "net/smtp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInboundRateLimiter_AllowsWithinBurst(t *testing.T) {
	rl := newInboundRateLimiter(60, 5, time.Minute)
	defer rl.Close()
	for i := 0; i < 5; i++ {
		if !rl.Allow("1.2.3.4") {
			t.Fatalf("call %d denied within burst", i+1)
		}
	}
}

func TestInboundRateLimiter_BlocksOnceBurstExhausted(t *testing.T) {
	// Very low refill so the burst is the only budget within the test window.
	rl := newInboundRateLimiter(1, 3, time.Minute)
	defer rl.Close()
	for i := 0; i < 3; i++ {
		if !rl.Allow("1.2.3.4") {
			t.Fatalf("call %d denied within burst", i+1)
		}
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("4th call allowed; expected rate-limit denial")
	}
}

func TestInboundRateLimiter_PerIPIsolation(t *testing.T) {
	rl := newInboundRateLimiter(1, 2, time.Minute)
	defer rl.Close()
	// Exhaust IP A's burst.
	rl.Allow("1.1.1.1")
	rl.Allow("1.1.1.1")
	if rl.Allow("1.1.1.1") {
		t.Fatal("IP A still allowed after burst")
	}
	// IP B has its own bucket.
	if !rl.Allow("2.2.2.2") {
		t.Fatal("IP B denied — buckets leaked across IPs")
	}
}

func TestInboundRateLimiter_NilIsAlwaysAllow(t *testing.T) {
	var rl *inboundRateLimiter
	if !rl.Allow("anything") {
		t.Fatal("nil limiter should allow")
	}
	// Close on nil must not panic.
	rl.Close()
}

func TestInboundRateLimiter_ZeroDisables(t *testing.T) {
	if rl := newInboundRateLimiter(0, 10, time.Minute); rl != nil {
		t.Fatal("zero rate should return nil limiter")
	}
	if rl := newInboundRateLimiter(-5, 10, time.Minute); rl != nil {
		t.Fatal("negative rate should return nil limiter")
	}
}

func TestInboundRateLimiter_EmptyIPAlwaysAllowed(t *testing.T) {
	rl := newInboundRateLimiter(60, 1, time.Minute)
	defer rl.Close()
	// Burst is 1; if "" mapped to a bucket it'd run out fast. It shouldn't.
	for i := 0; i < 100; i++ {
		if !rl.Allow("") {
			t.Fatalf("empty IP denied at call %d", i)
		}
	}
}

func TestInboundRateLimiter_EvictsIdleEntries(t *testing.T) {
	rl := newInboundRateLimiter(60, 5, 50*time.Millisecond)
	defer rl.Close()
	rl.Allow("9.9.9.9")
	if rl.size() != 1 {
		t.Fatalf("size = %d, want 1", rl.size())
	}
	// Force an eviction with a synthetic future time.
	rl.evictIdle(time.Now().Add(time.Hour))
	if rl.size() != 0 {
		t.Fatalf("size after eviction = %d, want 0", rl.size())
	}
}

func TestRemoteIP_StripsPort(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"1.2.3.4:567", "1.2.3.4"},
		{"[::1]:567", "::1"},
		{"[2001:db8::1]:25", "2001:db8::1"},
		{"127.0.0.1:0", "127.0.0.1"},
		{"", ""},
		{"not-a-host-port", "not-a-host-port"},
	}
	for _, c := range cases {
		if got := remoteIP(c.in); got != c.want {
			t.Errorf("remoteIP(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// recordingMetrics captures InboundMetrics calls for tests that need to
// observe rate-limit rejections without exposing internal state.
type recordingMetrics struct {
	mu       sync.Mutex
	rejected map[string]int
	inbound  map[string]int
	forward  map[string]int
}

func newRecordingMetrics() *recordingMetrics {
	return &recordingMetrics{
		rejected: make(map[string]int),
		inbound:  make(map[string]int),
		forward:  make(map[string]int),
	}
}

func (m *recordingMetrics) RecordInbound(c string) {
	m.mu.Lock()
	m.inbound[c]++
	m.mu.Unlock()
}
func (m *recordingMetrics) RecordForward(s string) {
	m.mu.Lock()
	m.forward[s]++
	m.mu.Unlock()
}
func (m *recordingMetrics) RecordRejected(r string) {
	m.mu.Lock()
	m.rejected[r]++
	m.mu.Unlock()
}
func (m *recordingMetrics) RecordFBLRecipientResolution(string) {}
func (m *recordingMetrics) RecordSuppression(string)            {}
func (m *recordingMetrics) RecordInboxRecipientLookup(string)   {}
func (m *recordingMetrics) rejectedCount(reason string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rejected[reason]
}

// TestInbound_RateLimitRejects421OverWire wires the limiter into a real
// SMTP server bound to 127.0.0.1, sends N+1 messages over the burst, and
// asserts the (N+1)th gets a 421 with the expected enhanced code.
func TestInbound_RateLimitRejects421OverWire(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	memberHash := MemberHashFromDID("did:plc:testmember")
	memberLookup := func(ctx context.Context, hash string) (string, bool) {
		if hash == memberHash {
			return "did:plc:testmember", true
		}
		return "", false
	}

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
		// Tight rate so the test runs fast: 60/min = 1/sec, burst=2.
		// Three messages in immediate succession exhausts the bucket
		// before the next token is minted.
		RateLimitMsgsPerMinute: 60,
		RateLimitBurst:         2,
	}, func(ctx context.Context, did, rcpt, btype, status, details string) {}, memberLookup)
	metrics := newRecordingMetrics()
	srv.SetMetrics(metrics)

	go srv.ListenAndServe()
	defer srv.Close()

	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	rcptHash := RecipientHashFromAddr("user@example.com")
	verp := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, rcptHash)
	body := []byte("From: a@b\r\nTo: " + verp + "\r\n\r\nbody\r\n")

	// Each call opens a fresh TCP session; same client IP (127.0.0.1).
	// The first two should succeed, the third should get 421.
	send := func() error {
		return gosmtp.SendMail(addr, nil, "a@b.example", []string{verp}, body)
	}

	if err := send(); err != nil {
		t.Fatalf("call 1: %v", err)
	}
	if err := send(); err != nil {
		t.Fatalf("call 2: %v", err)
	}
	err = send()
	if err == nil {
		t.Fatal("call 3: expected rate-limit error, got success")
	}
	// net/smtp surfaces the server reply verbatim in err.Error();
	// substring-check the 421 code rather than asserting on a private type.
	if !strings.Contains(err.Error(), "421") {
		t.Errorf("err = %v, want to contain 421", err)
	}
	// Metric must have been incremented for the rejection.
	if got := metrics.rejectedCount("rate_limit"); got != 1 {
		t.Errorf("rejected[rate_limit] = %d, want 1", got)
	}
}

// TestInbound_RateLimitDisabledByDefault verifies legacy behavior: when
// RateLimitMsgsPerMinute is 0 (default), no rejections occur regardless
// of burst.
func TestInbound_RateLimitDisabledByDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	memberHash := MemberHashFromDID("did:plc:testmember")
	memberLookup := func(ctx context.Context, hash string) (string, bool) {
		if hash == memberHash {
			return "did:plc:testmember", true
		}
		return "", false
	}
	var bounces atomic.Int32
	onBounce := func(ctx context.Context, did, rcpt, btype, status, details string) {
		bounces.Add(1)
	}

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
		// Rate-limit explicitly NOT set → disabled.
	}, onBounce, memberLookup)
	go srv.ListenAndServe()
	defer srv.Close()

	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	rcptHash := RecipientHashFromAddr("user@example.com")
	verp := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, rcptHash)
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n" +
		"From: mailer-daemon@example.com\r\n" +
		"To: " + verp + "\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"failed\r\n--b1\r\n" +
		"Content-Type: message/delivery-status\r\n\r\n" +
		"Final-Recipient: rfc822; user@example.com\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n--b1--\r\n"

	for i := 0; i < 10; i++ {
		if err := gosmtp.SendMail(addr, nil, "mailer-daemon@example.com", []string{verp}, []byte(dsn)); err != nil {
			t.Fatalf("send %d: %v", i+1, err)
		}
	}
}
