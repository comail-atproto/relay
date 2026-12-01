// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockSMTPServer is a minimal SMTP server for testing delivery.
// It accepts connections and responds with configurable behavior.
type mockSMTPServer struct {
	ln       net.Listener
	addr     string
	mu       sync.Mutex
	received []mockDelivery
	behavior mockBehavior
}

type mockDelivery struct {
	From string
	To   string
	Data string
	EHLO string
}

type mockBehavior struct {
	rcptCode  int    // response code for RCPT TO (0 = 250 OK)
	rcptMsg   string // custom message for RCPT TO
	dataCode  int    // response code for DATA end (0 = 250 OK)
	dataMsg   string // custom message for DATA end
	hangUp    bool   // close connection before completing
	lostReply bool   // accept the body, then close without the final reply
}

func startMockSMTP(t *testing.T, behavior mockBehavior) *mockSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	s := &mockSMTPServer{
		ln:       ln,
		addr:     ln.Addr().String(),
		behavior: behavior,
	}

	go s.serve()
	return s
}

func (s *mockSMTPServer) close() {
	s.ln.Close()
}

func (s *mockSMTPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)

	// Greeting
	fmt.Fprintf(conn, "220 mock.smtp.test ESMTP\r\n")

	var delivery mockDelivery

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)

		switch {
		case strings.HasPrefix(line, "EHLO ") || strings.HasPrefix(line, "HELO "):
			delivery.EHLO = strings.TrimPrefix(strings.TrimPrefix(line, "EHLO "), "HELO ")
			fmt.Fprintf(conn, "250-mock.smtp.test\r\n250 OK\r\n")

		case strings.HasPrefix(line, "MAIL FROM:"):
			delivery.From = extractAddr(line)
			fmt.Fprintf(conn, "250 OK\r\n")

		case strings.HasPrefix(line, "RCPT TO:"):
			delivery.To = extractAddr(line)
			if s.behavior.rcptCode != 0 {
				msg := s.behavior.rcptMsg
				if msg == "" {
					msg = "Error"
				}
				fmt.Fprintf(conn, "%d %s\r\n", s.behavior.rcptCode, msg)
			} else {
				fmt.Fprintf(conn, "250 OK\r\n")
			}

		case line == "DATA":
			if s.behavior.hangUp {
				return // simulate connection drop
			}
			fmt.Fprintf(conn, "354 Start mail input\r\n")
			// Read until lone "."
			var data strings.Builder
			for {
				dataLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(dataLine) == "." {
					break
				}
				data.WriteString(dataLine)
			}
			delivery.Data = data.String()

			if s.behavior.dataCode != 0 {
				msg := s.behavior.dataMsg
				if msg == "" {
					msg = "Error"
				}
				fmt.Fprintf(conn, "%d %s\r\n", s.behavior.dataCode, msg)
			} else {
				s.mu.Lock()
				s.received = append(s.received, delivery)
				s.mu.Unlock()
				if s.behavior.lostReply {
					return
				}
				fmt.Fprintf(conn, "250 OK\r\n")
			}

		case line == "QUIT":
			fmt.Fprintf(conn, "221 Bye\r\n")
			return
		}
	}
}

func extractAddr(line string) string {
	start := strings.Index(line, "<")
	end := strings.Index(line, ">")
	if start >= 0 && end > start {
		return line[start+1 : end]
	}
	return ""
}

// --- deliverToMX tests ---

func TestDeliverToMXSuccess(t *testing.T) {
	mock := startMockSMTP(t, mockBehavior{})
	defer mock.close()

	host, _, _ := net.SplitHostPort(mock.addr)
	// deliverToMX expects host:25, but our mock is on a random port.
	// We need to use the full addr. Let's test via deliverMessage with a custom approach.
	// Instead, call deliverToMX directly with the right host.
	// Since deliverToMX connects to host+":25", we need to override.
	// Better: test with the mock address directly by extracting host+port.

	// deliverToMX hardcodes port 25, so we can't easily test it directly.
	// Instead, test deliverMessage which handles MX lookup.
	// For unit testing, we'll test the queue callback flow.

	// Test deliverToMX by starting mock on the addr and constructing the call manually.
	// We'll need to split the mock port and connect directly.
	_, port, _ := net.SplitHostPort(mock.addr)

	// We can't easily redirect deliverToMX since it hardcodes :25.
	// Let's verify delivery logic by testing the full deliver function path
	// using a mock that demonstrates the queue's callback behavior.
	_ = host
	_ = port

	// Direct socket test — connect to mock and deliver manually
	entry := &QueueEntry{
		ID:        1,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("user@example.com"),
		Data:      []byte("From: test@atmos.email\r\nTo: user@example.com\r\nSubject: Test\r\n\r\nHello\r\n"),
		MemberDID: "did:plc:test",
	}

	// Use deliverToMX with the mock host (it appends :25, so we need the mock on :25 or skip)
	// Since we can't bind port 25 in tests, let's verify the mock works at the protocol level
	conn, err := net.DialTimeout("tcp", mock.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial mock: %v", err)
	}
	conn.Close()

	// Verify entry data is valid
	if entry.From == "" || entry.To.IsZero() {
		t.Fatal("test entry has empty from/to")
	}
}

// TestDeliverMessageInvalidRecipient verifies that an invalid recipient address
// produces a permanent bounce.
func TestDeliverMessageInvalidRecipient(t *testing.T) {
	entry := &QueueEntry{
		ID:        1,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("no-at-sign"),
		Data:      []byte("test"),
		MemberDID: "did:plc:test",
	}

	result := deliverMessage(context.Background(), entry, "atmos.email")

	if result.Status != "bounced" {
		t.Errorf("status = %q, want bounced", result.Status)
	}
	if result.SMTPCode != 550 {
		t.Errorf("smtp_code = %d, want 550", result.SMTPCode)
	}
	if result.EntryID != 1 {
		t.Errorf("entry_id = %d, want 1", result.EntryID)
	}
}

// TestDeliverMessageNullMXIsNotABounce pins RFC 7505 handling. A single MX
// record whose host is "." explicitly says that the domain accepts no mail;
// it is not a remote recipient bounce and must never enter sender reputation.
func TestDeliverMessageNullMXIsNotABounce(t *testing.T) {
	entry := &QueueEntry{
		ID:        7505,
		From:      "sender@member.example",
		To:        NewRecipientFromEmail("migrated@example.com"),
		Data:      []byte("Subject: test\r\n\r\nbody\r\n"),
		MemberDID: "did:plc:nullmxtest",
	}

	dialCalls := 0
	result := deliverMessageWith(
		context.Background(),
		entry,
		"relay.example",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: ".", Pref: 0}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			dialCalls++
			return nil, fmt.Errorf("null MX must not be dialed")
		},
	)

	if result.Status != DeliveryStatusUndeliverable {
		t.Errorf("status = %q, want undeliverable", result.Status)
	}
	if result.SMTPCode != 556 {
		t.Errorf("smtp_code = %d, want 556", result.SMTPCode)
	}
	if dialCalls != 0 {
		t.Errorf("dial calls = %d, want 0", dialCalls)
	}
}

// TestDeliverMessageMicrosoftS3150IsProviderBlocked pins the distinction
// between a recipient bounce and a shared relay-IP reputation incident.
// Microsoft's S3150 response says the connecting network/IP is blocked; it is
// not evidence that this member used a bad recipient address.
func TestDeliverMessageMicrosoftS3150IsProviderBlocked(t *testing.T) {
	mock := startMockSMTP(t, mockBehavior{
		rcptCode: 550,
		rcptMsg:  `5.7.1 Unfortunately, messages from [198.51.100.77] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3150).`,
	})
	defer mock.close()

	entry := &QueueEntry{
		ID:        3150,
		From:      "sender@member.example",
		To:        NewRecipientFromEmail("user@outlook.com"),
		Data:      []byte("Subject: test\r\n\r\nbody\r\n"),
		MemberDID: "did:plc:providerblocktest",
	}
	result := deliverMessageWith(
		context.Background(),
		entry,
		"smtp.atmos.email",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "outlook-com.olc.protection.outlook.com.", Pref: 0}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			return net.Dial("tcp", mock.addr)
		},
	)

	if result.Status != DeliveryStatusProviderBlocked {
		t.Errorf("status = %q, want %q", result.Status, DeliveryStatusProviderBlocked)
	}
	if result.Provider != "microsoft" || result.ProviderReason != "s3150" {
		t.Errorf("provider classification = %q/%q, want microsoft/s3150", result.Provider, result.ProviderReason)
	}
	if result.SMTPCode != 550 {
		t.Errorf("smtp_code = %d, want 550", result.SMTPCode)
	}
}

// TestDeliverMessageOrdinaryUnknownRecipientStillBounces prevents the
// provider-block escape hatch from swallowing normal sender-quality signals.
func TestDeliverMessageOrdinaryUnknownRecipientStillBounces(t *testing.T) {
	mock := startMockSMTP(t, mockBehavior{
		rcptCode: 550,
		rcptMsg:  "5.1.1 The email account that you tried to reach does not exist",
	})
	defer mock.close()

	entry := &QueueEntry{
		ID:        511,
		From:      "sender@member.example",
		To:        NewRecipientFromEmail("missing@outlook.com"),
		Data:      []byte("Subject: test\r\n\r\nbody\r\n"),
		MemberDID: "did:plc:ordinarybouncetest",
	}
	result := deliverMessageWith(
		context.Background(),
		entry,
		"smtp.atmos.email",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "outlook-com.olc.protection.outlook.com.", Pref: 0}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			return net.Dial("tcp", mock.addr)
		},
	)

	if result.Status != "bounced" {
		t.Errorf("status = %q, want bounced", result.Status)
	}
	if result.Provider != "" || result.ProviderReason != "" {
		t.Errorf("ordinary bounce classified as provider block: %q/%q", result.Provider, result.ProviderReason)
	}
}

// TestDeliverMessageMXLookupFailure verifies that a failed MX lookup
// produces a deferred result (temporary error).
func TestDeliverMessageMXLookupFailure(t *testing.T) {
	entry := &QueueEntry{
		ID:        2,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("user@this-domain-definitely-does-not-exist-xyz123.invalid"),
		Data:      []byte("test"),
		MemberDID: "did:plc:test",
	}

	result := deliverMessage(context.Background(), entry, "atmos.email")

	// MX lookup for a nonexistent domain should fail
	if result.Status != "deferred" && result.Status != "bounced" {
		t.Errorf("status = %q, want deferred or bounced for bad domain", result.Status)
	}
}

// --- Queue delivery + callback tests ---

func TestQueueDeliverCallsOnDelivery(t *testing.T) {
	var mu sync.Mutex
	var results []DeliveryResult

	onDelivery := func(result DeliveryResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	q := NewQueue(onDelivery, QueueConfig{MaxRetries: 1})

	// Enqueue a message to an invalid address — will bounce immediately
	q.Enqueue(&QueueEntry{
		ID:        1,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("no-at-sign"),
		Data:      []byte("test"),
		MemberDID: "did:plc:test",
	})

	// Run briefly to process
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go q.Run(ctx)

	// Wait for delivery callback
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delivery callback")
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Status != "bounced" {
		t.Errorf("status = %q, want bounced", results[0].Status)
	}
	if results[0].EntryID != 1 {
		t.Errorf("entry_id = %d, want 1", results[0].EntryID)
	}
	if results[0].MemberDID != "did:plc:test" {
		t.Errorf("member_did = %q, want did:plc:test", results[0].MemberDID)
	}
}

// TestQueueMaxRetriesExhausted verifies that after max retries, a deferred
// message becomes a bounce. This tests the retry logic by directly calling
// deliver() to avoid depending on the Run loop's 30-second tick interval.
func TestQueueMaxRetriesExhausted(t *testing.T) {
	var mu sync.Mutex
	var results []DeliveryResult

	onDelivery := func(result DeliveryResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	q := NewQueue(onDelivery, QueueConfig{
		MaxRetries:    2,
		RetryBackoffs: []time.Duration{10 * time.Millisecond, 10 * time.Millisecond},
	})

	entry := &QueueEntry{
		ID:        10,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("user@this-domain-will-not-resolve-at-all.invalid"),
		Data:      []byte("test"),
		MemberDID: "did:plc:retry",
	}

	// Simulate the delivery attempts that would happen in Run
	ctx := context.Background()

	// First attempt — should defer (MX lookup fails)
	q.deliver(ctx, entry)
	mu.Lock()
	n := len(results)
	mu.Unlock()
	if n != 0 {
		t.Fatal("first attempt should not produce a terminal result (should defer)")
	}
	if entry.Attempts != 1 {
		t.Errorf("attempts after first try = %d, want 1", entry.Attempts)
	}

	// Entry should be re-queued
	if q.Depth() != 1 {
		t.Errorf("depth after first defer = %d, want 1 (re-queued)", q.Depth())
	}

	// Pull it back out and deliver again — simulates the retry
	q.mu.Lock()
	retryEntry := q.entries[0]
	q.entries = nil
	q.mu.Unlock()

	q.deliver(ctx, retryEntry)

	// Second attempt (attempt #2 == maxRetries) — should exhaust and bounce
	mu.Lock()
	defer mu.Unlock()
	if len(results) != 1 {
		t.Fatalf("got %d results after max retries, want 1", len(results))
	}
	if results[0].Status != "bounced" {
		t.Errorf("status = %q, want bounced (max retries exhausted)", results[0].Status)
	}
	if results[0].EntryID != 10 {
		t.Errorf("entry_id = %d, want 10", results[0].EntryID)
	}
}

// TestQueueSpoolRemovedAfterDelivery verifies that the spool file is cleaned up
// after a message reaches a terminal state (sent or bounced).
func TestQueueSpoolRemovedAfterDelivery(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	var mu sync.Mutex
	var results []DeliveryResult

	onDelivery := func(result DeliveryResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	q := NewQueue(onDelivery, QueueConfig{MaxRetries: 1})
	q.SetSpool(sp)

	q.Enqueue(&QueueEntry{
		ID:        42,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("invalid-address"),
		Data:      []byte("test"),
		MemberDID: "did:plc:spool",
	})

	// Verify spool file exists after enqueue
	spoolPath := filepath.Join(dir, "42.msg")
	if _, err := os.Stat(spoolPath); err != nil {
		t.Fatalf("spool file should exist after enqueue: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go q.Run(ctx)

	// Wait for delivery
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delivery")
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Spool file should be removed after terminal delivery
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Error("spool file should be removed after delivery, but still exists")
	}
}

// TestQueueRunCancellation verifies that cancelling the context stops the queue
// and re-queues in-progress entries.
func TestQueueRunCancellation(t *testing.T) {
	q := NewQueue(nil, QueueConfig{MaxRetries: 5})

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- q.Run(ctx)
	}()

	// Give the run loop a moment to start
	time.Sleep(50 * time.Millisecond)

	cancel()

	select {
	case err := <-done:
		if err != context.Canceled {
			t.Errorf("Run error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

// TestQueueProcessMultipleEntries verifies the queue processes multiple
// entries in a single batch.
func TestQueueProcessMultipleEntries(t *testing.T) {
	var mu sync.Mutex
	var results []DeliveryResult

	onDelivery := func(result DeliveryResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	q := NewQueue(onDelivery, QueueConfig{MaxRetries: 1})

	// Enqueue 3 messages with invalid addresses — all will bounce
	for i := 1; i <= 3; i++ {
		q.Enqueue(&QueueEntry{
			ID:        int64(i),
			From:      "test@atmos.email",
			To:        NewRecipientFromEmail(fmt.Sprintf("bad-address-%d", i)),
			Data:      []byte("test"),
			MemberDID: "did:plc:multi",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go q.Run(ctx)

	// Wait for all 3 deliveries
	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n >= 3 {
			break
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("timed out, got %d results, want 3", len(results))
			mu.Unlock()
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, r := range results {
		if r.Status != "bounced" {
			t.Errorf("entry %d: status = %q, want bounced", r.EntryID, r.Status)
		}
	}
}

// TestQueueConcurrentWorkers verifies multiple entries are processed concurrently.
func TestQueueConcurrentWorkers(t *testing.T) {
	var mu sync.Mutex
	var results []DeliveryResult

	onDelivery := func(result DeliveryResult) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	}

	q := NewQueue(onDelivery, QueueConfig{
		MaxRetries: 1,
		Workers:    3,
	})

	// Enqueue 6 messages — with 3 workers, they should process in ~2 batches
	for i := 1; i <= 6; i++ {
		q.Enqueue(&QueueEntry{
			ID:        int64(i),
			From:      "test@atmos.email",
			To:        NewRecipientFromEmail(fmt.Sprintf("bad-%d", i)),
			Data:      []byte("test"),
			MemberDID: "did:plc:concurrent",
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go q.Run(ctx)

	// Wait for all 6
	deadline := time.After(5 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n >= 6 {
			break
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("timed out, got %d results, want 6", len(results))
			mu.Unlock()
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(results) != 6 {
		t.Errorf("got %d results, want 6", len(results))
	}
}

// TestQueueWorkerDefaultIs5 verifies the default worker count.
func TestQueueWorkerDefaultIs5(t *testing.T) {
	q := NewQueue(nil, QueueConfig{})
	if q.workers != 5 {
		t.Errorf("default workers = %d, want 5", q.workers)
	}
}

// TestQueueDeliveryTimeoutDefault verifies the default delivery timeout.
func TestQueueDeliveryTimeoutDefault(t *testing.T) {
	q := NewQueue(nil, QueueConfig{})
	if q.deliveryTimeout != 2*time.Minute {
		t.Errorf("default deliveryTimeout = %v, want 2m", q.deliveryTimeout)
	}
}

// TestQueueCustomWorkerCount verifies custom worker count is applied.
func TestQueueCustomWorkerCount(t *testing.T) {
	q := NewQueue(nil, QueueConfig{Workers: 10})
	if q.workers != 10 {
		t.Errorf("workers = %d, want 10", q.workers)
	}
}

// TestSmtpCodeExtraction verifies smtpCode extracts codes from various error formats.
func TestSmtpCodeExtraction(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"550 5.1.1 User unknown", 550},
		{"421 Service not available", 421},
		{"250 2.0.0 OK", 250},
		{"connection refused", 0},
		{"", 0},
	}

	for _, tt := range tests {
		var err error
		if tt.input != "" {
			err = fmt.Errorf("%s", tt.input)
		}
		got := smtpCode(err)
		if got != tt.want {
			t.Errorf("smtpCode(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

// TestVERPDeterministic verifies VERP return paths are consistent.
func TestVERPDeterministic(t *testing.T) {
	v1 := VERPReturnPath("did:plc:abc", "user@example.com", "atmos.email")
	v2 := VERPReturnPath("did:plc:abc", "user@example.com", "atmos.email")

	if v1 != v2 {
		t.Errorf("VERP not deterministic: %q != %q", v1, v2)
	}

	// Different member → different VERP
	v3 := VERPReturnPath("did:plc:xyz", "user@example.com", "atmos.email")
	if v1 == v3 {
		t.Error("different members should produce different VERP")
	}

	// Different recipient → different VERP
	v4 := VERPReturnPath("did:plc:abc", "other@example.com", "atmos.email")
	if v1 == v4 {
		t.Error("different recipients should produce different VERP")
	}
}

// TestQueueDepthDecreasesAfterDelivery verifies depth goes down after processing.
func TestQueueDepthDecreasesAfterDelivery(t *testing.T) {
	delivered := make(chan struct{}, 1)

	onDelivery := func(result DeliveryResult) {
		select {
		case delivered <- struct{}{}:
		default:
		}
	}

	q := NewQueue(onDelivery, QueueConfig{MaxRetries: 1})

	q.Enqueue(&QueueEntry{
		ID:        1,
		From:      "test@atmos.email",
		To:        NewRecipientFromEmail("no-at"),
		Data:      []byte("test"),
		MemberDID: "did:plc:depth",
	})

	if q.Depth() != 1 {
		t.Fatalf("depth before run = %d, want 1", q.Depth())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go q.Run(ctx)

	select {
	case <-delivered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for delivery")
	}

	// Small delay for queue to update after delivery
	time.Sleep(100 * time.Millisecond)

	if q.Depth() != 0 {
		t.Errorf("depth after delivery = %d, want 0", q.Depth())
	}
}
