// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Cross-component integration tests for the queue's crash-safety
// guarantees. Installment 3 of #254.
//
// What this pins
// ---------------
//
// The relay's queue is at-least-once: a message that successfully
// reaches Enqueue's spool.Write call survives any crash that happens
// before delivery completes. On restart the spool is reloaded and the
// message is re-delivered. We pin two flavors of that:
//
//   1. TestIntegration_CrashSafety_NoLossAcrossRestart — the simple
//      case. Enqueue happens, the process "crashes" before the
//      delivery worker even runs. New process loads the spool and
//      delivers cleanly. No loss, exactly one delivery.
//
//   2. TestIntegration_CrashSafety_DeferredSurvivesRestart — the
//      retry case. Enqueue happens, the deliver worker runs, the
//      remote MTA returns a 4xx (deferred). The entry is not removed
//      from spool because it's still pending. The process "crashes",
//      a new process reloads the spool, delivers cleanly on the
//      retry. The contract is that a deferred entry is durable —
//      losing it would silently drop a message the relay still owed
//      the sender.
//
// What this DOESN'T pin (and why)
// --------------------------------
//
// There is a narrow duplicate window in queue.go's deliver():
//
//     result := q.deliverFunc(...)        // remote MTA returns 250 OK
//     // <-- crash here means duplicate -->
//     spool.Remove(entry.ID)              // entry only released here
//     onDelivery(result)
//
// If the process dies between deliverFunc returning "sent" and
// spool.Remove succeeding, the message is in the recipient's inbox
// AND still in our spool. On restart it gets delivered again. This
// is the at-least-once tax: recipients dedupe via Message-ID (which
// the relay sets per RFC 5322), so this rarely manifests as visible
// duplicate mail, but the assumption is real and worth being explicit
// about.
//
// Testing that window cleanly would require a fault-injection seam
// (a hook that panics between deliverFunc and spool.Remove). Adding
// that just for one test would pollute the queue's API surface for
// negligible coverage gain — the actual production bug the seam
// would catch is already covered by spool_durability_test.go's tmp-
// residue and rename-failure tests, which exercise the precise file-
// system invariants the duplicate window depends on.
//
// Risk profile: zero — entirely additive test code. No production
// change.

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestIntegration_CrashSafety_NoLossAcrossRestart pins the no-loss
// guarantee for the simple pre-delivery crash. A message enqueued by
// Queue#1 must be delivered by Queue#2 after Queue#1 dies before its
// worker had a chance to run.
func TestIntegration_CrashSafety_NoLossAcrossRestart(t *testing.T) {
	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	spoolDir := t.TempDir()
	spool := NewSpool(spoolDir)

	// --- Phase 1: Queue#1 (the "doomed" process) ---
	//
	// We construct it but never call Run. That simulates the cleanest
	// possible crash window: between Enqueue durably hitting the spool
	// and the worker picking it up. If the spool isn't actually durable,
	// Phase 2 will fail to load anything.
	q1 := NewQueue(nil, QueueConfig{
		MaxSize:     8,
		Workers:     1,
		RelayDomain: "relay.test",
		// Production lookup/dial — we won't run the queue, so they
		// never fire. Leaving them as defaults makes the failure
		// mode obvious if Run somehow does execute.
	})
	q1.SetSpool(spool)

	// Enqueue 3 messages. Each one writes to spool BEFORE the memory
	// append, per queue.go:147-167. After this loop returns, all 3
	// must be on disk.
	bodies := [][]byte{
		[]byte("From: a@x\r\nTo: b@y\r\n\r\none\r\n"),
		[]byte("From: a@x\r\nTo: c@y\r\n\r\ntwo\r\n"),
		[]byte("From: a@x\r\nTo: d@y\r\n\r\nthree\r\n"),
	}
	for i, body := range bodies {
		if err := q1.Enqueue(&QueueEntry{
			ID:        int64(i + 1),
			From:      "bounces+abc@relay.test",
			To:        NewRecipientFromEmail([]string{"b@y", "c@y", "d@y"}[i]),
			Data:      body,
			MemberDID: "did:plc:crashsafetyaaaaaaaaaaa",
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}

	// "Crash": drop q1 on the floor without running it. The spool is
	// the only thing that should matter for the next phase.
	q1 = nil

	// --- Phase 2: Queue#2 (the "recovered" process) ---
	//
	// Brand new Queue, same spool dir. LoadSpool must find all 3
	// entries; Run must deliver them all to the fake MTA exactly
	// once each.
	var (
		results []DeliveryResult
		mu      sync.Mutex
	)
	onDelivery := func(r DeliveryResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}
	q2 := NewQueue(onDelivery, QueueConfig{
		MaxSize:         8,
		Workers:         1,
		RelayDomain:     "relay.test",
		MaxRetries:      1,
		RetryBackoffs:   []time.Duration{10 * time.Millisecond},
		DeliveryTimeout: 5 * time.Second,
		LookupMX: func(ctx context.Context, domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "fake-mta.test", Pref: 0}}, nil
		},
		DialMX: func(ctx context.Context, mxHost string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		},
	})
	q2.SetSpool(spool)

	loaded, err := q2.LoadSpool()
	if err != nil {
		t.Fatalf("LoadSpool: %v", err)
	}
	if loaded != len(bodies) {
		t.Fatalf("LoadSpool reloaded %d entries, want %d (no-loss guarantee broken)", loaded, len(bodies))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = q2.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(results)
		mu.Unlock()
		if got >= len(bodies) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	// (1) Each message was delivered exactly once.
	mu.Lock()
	gotResults := append([]DeliveryResult(nil), results...)
	mu.Unlock()
	if len(gotResults) != len(bodies) {
		t.Fatalf("delivery count = %d, want %d", len(gotResults), len(bodies))
	}
	sentCount := 0
	for _, r := range gotResults {
		if r.Status == "sent" {
			sentCount++
		}
	}
	if sentCount != len(bodies) {
		t.Errorf("sent count = %d, want %d (statuses: %+v)", sentCount, len(bodies), gotResults)
	}

	// (2) Fake MTA actually received every body, one each. This
	// catches the case where the spool reload is lossy in some way
	// the result-channel doesn't expose (e.g. only N-1 entries were
	// successfully reconstructed and the one we lost would have
	// produced a different result).
	mta.mu.Lock()
	captured := append([]capturedDelivery(nil), mta.receivedMessages...)
	mta.mu.Unlock()
	if len(captured) != len(bodies) {
		t.Fatalf("fake MTA captured %d messages, want %d", len(captured), len(bodies))
	}
	for _, want := range bodies {
		found := false
		for _, got := range captured {
			if bytes.Equal(got.data, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("a message was lost across the simulated crash: %q", want)
		}
	}

	// (3) Spool is empty after the run. If a successful delivery
	// leaves a spool file behind, the next restart would re-deliver
	// it (the duplicate-window bug we explicitly call out at the top
	// of this file would manifest as a permanent regression).
	matches, err := filepath.Glob(filepath.Join(spoolDir, "*.msg"))
	if err != nil {
		t.Fatalf("glob spool: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("spool not empty after successful run: %v", matches)
	}
}

// TestIntegration_CrashSafety_DeferredSurvivesRestart pins the
// trickier case: a delivery attempt happened, the remote returned 4xx,
// and the entry is parked for retry. The process dies before the
// retry fires. The new process must reload the deferred entry and
// retry it — losing it would silently drop a message we still owe
// the sender.
func TestIntegration_CrashSafety_DeferredSurvivesRestart(t *testing.T) {
	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	spoolDir := t.TempDir()
	spool := NewSpool(spoolDir)

	// --- Phase 1: Queue#1 — deliver returns "deferred" ---
	//
	// We use a custom DeliverFunc instead of LookupMX/DialMX because
	// we want to precisely control the result without involving real
	// SMTP semantics. The bytes-on-the-wire and EHLO assertions are
	// already pinned by the inst. 1+2 tests — here we care about the
	// queue's spool-vs-memory bookkeeping after a deferred result.
	deferAttempts := int32(0)
	q1 := NewQueue(nil, QueueConfig{
		MaxSize:       4,
		Workers:       1,
		RelayDomain:   "relay.test",
		MaxRetries:    5,
		RetryBackoffs: []time.Duration{10 * time.Millisecond},
		DeliverFunc: func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
			atomic.AddInt32(&deferAttempts, 1)
			return DeliveryResult{
				EntryID:   entry.ID,
				MemberDID: entry.MemberDID,
				Recipient: entry.To.Email,
				Status:    "deferred",
				Error:     "451 try later",
			}
		},
	})
	q1.SetSpool(spool)

	body := []byte("From: a@x\r\nTo: b@y\r\nMessage-ID: <deferred-1@x>\r\n\r\ndeferred body\r\n")
	if err := q1.Enqueue(&QueueEntry{
		ID:        42,
		From:      "bounces+abc@relay.test",
		To:        NewRecipientFromEmail("b@y"),
		Data:      body,
		MemberDID: "did:plc:crashsafetybbbbbbbbbbb",
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	done1 := make(chan struct{})
	go func() {
		_ = q1.Run(ctx1)
		close(done1)
	}()

	// Wait until at least one deliver attempt has fired and produced
	// a deferred result. Then "crash" — cancel ctx1 and abandon q1.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&deferAttempts) >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt32(&deferAttempts) < 1 {
		t.Fatal("Queue#1 did not attempt delivery within the test window")
	}
	cancel1()
	<-done1

	// Spool must still contain the entry — deferred ≠ terminal, so
	// queue.go:349-354 must not have removed it.
	matches, err := filepath.Glob(filepath.Join(spoolDir, "*.msg"))
	if err != nil {
		t.Fatalf("glob spool after deferred crash: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("spool entries after deferred crash = %d, want 1 (durability of deferred entries broken)", len(matches))
	}

	// --- Phase 2: Queue#2 — deliver succeeds ---
	var (
		results []DeliveryResult
		mu      sync.Mutex
	)
	onDelivery := func(r DeliveryResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}
	q2 := NewQueue(onDelivery, QueueConfig{
		MaxSize:         4,
		Workers:         1,
		RelayDomain:     "relay.test",
		MaxRetries:      1,
		RetryBackoffs:   []time.Duration{10 * time.Millisecond},
		DeliveryTimeout: 5 * time.Second,
		LookupMX: func(ctx context.Context, domain string) ([]*net.MX, error) {
			return []*net.MX{{Host: "fake-mta.test", Pref: 0}}, nil
		},
		DialMX: func(ctx context.Context, mxHost string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		},
	})
	q2.SetSpool(spool)

	loaded, err := q2.LoadSpool()
	if err != nil {
		t.Fatalf("Queue#2 LoadSpool: %v", err)
	}
	if loaded != 1 {
		t.Fatalf("Queue#2 LoadSpool = %d, want 1 (the deferred entry must reload)", loaded)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	done2 := make(chan struct{})
	go func() {
		_ = q2.Run(ctx2)
		close(done2)
	}()

	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(results)
		mu.Unlock()
		if got >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel2()
	<-done2

	// (1) The deferred entry was retried successfully.
	mu.Lock()
	gotResults := append([]DeliveryResult(nil), results...)
	mu.Unlock()
	if len(gotResults) != 1 {
		t.Fatalf("delivery count after retry = %d, want 1", len(gotResults))
	}
	if gotResults[0].Status != "sent" {
		t.Errorf("retry status = %q, want sent (Error=%q)", gotResults[0].Status, gotResults[0].Error)
	}

	// (2) Fake MTA captured exactly the body we enqueued in Phase 1.
	mta.mu.Lock()
	captured := append([]capturedDelivery(nil), mta.receivedMessages...)
	mta.mu.Unlock()
	if len(captured) != 1 {
		t.Fatalf("fake MTA captured %d messages on retry, want 1", len(captured))
	}
	if !bytes.Equal(captured[0].data, body) {
		t.Errorf("retried body differs from enqueued body\nenqueued: %q\ncaptured: %q", body, captured[0].data)
	}

	// (3) Spool is empty after successful retry.
	matches, err = filepath.Glob(filepath.Join(spoolDir, "*.msg"))
	if err != nil {
		t.Fatalf("glob spool after retry: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("spool not empty after successful retry: %v", matches)
	}
}
