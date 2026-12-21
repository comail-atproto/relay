// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestRelayServesOtherSendersDuringLargeBurst(t *testing.T) {
	started := make(chan *QueueEntry, 2)
	finish := make(chan struct{})
	q := NewQueue(nil, QueueConfig{Workers: 2, DeliverFunc: func(ctx context.Context, e *QueueEntry, _ string) DeliveryResult {
		started <- e
		select {
		case <-finish:
		case <-ctx.Done():
		}
		return DeliveryResult{Status: "sent"}
	}})
	metrics := NewMetrics(prometheus.NewRegistry())
	q.SetMetrics(metrics)
	enqueue := func(id int64, sender string) {
		t.Helper()
		if err := q.Enqueue(&QueueEntry{ID: id, MemberDID: sender}); err != nil {
			t.Fatal(err)
		}
	}
	for id := int64(1); id <= 1000; id++ {
		enqueue(id, "bulk")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = q.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	next := func() *QueueEntry {
		t.Helper()
		select {
		case e := <-started:
			return e
		case <-time.After(3 * time.Second):
			t.Fatal("free delivery slot was not used")
			return nil
		}
	}
	next()
	next()
	if depth := q.Depth(); depth != 998 {
		t.Fatalf("waiting deliveries = %d, want 998", depth)
	}
	if depth := testutil.ToFloat64(metrics.DeliveryQueueDepth); depth != 998 {
		t.Fatalf("reported queue depth = %v, want 998", depth)
	}
	enqueue(1001, "small")
	if err := q.UndoSend(999, "bulk"); err != nil {
		t.Fatalf("cancel a waiting delivery: %v", err)
	}
	finish <- struct{}{}
	if e := next(); e.ID != 1001 {
		t.Fatalf("next worker took delivery %d instead of the new sender", e.ID)
	}
}

func TestRelayUsesIdleWorkerWhileEarlierDeliveryWaits(t *testing.T) {
	blocked := make(chan struct{})
	completed := make(chan struct{})
	q := NewQueue(nil, QueueConfig{Workers: 2, DeliverFunc: func(ctx context.Context, e *QueueEntry, _ string) DeliveryResult {
		if e.ID == 1 {
			close(blocked)
			<-ctx.Done()
		} else {
			close(completed)
		}
		return DeliveryResult{Status: "sent"}
	}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = q.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	if err := q.Enqueue(&QueueEntry{ID: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("first delivery did not start")
	}
	if err := q.Enqueue(&QueueEntry{ID: 2}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-completed:
	case <-time.After(3 * time.Second):
		t.Fatal("slow delivery blocked an idle worker")
	}
}

// Run one synchronous sweep for tests that inspect the queue between attempts.
func (q *Queue) processReady(ctx context.Context) {
	now := time.Now()
	var lastSender string
	for ctx.Err() == nil {
		e := q.takeReady(now, lastSender)
		if e == nil {
			return
		}
		lastSender = e.MemberDID
		q.deliver(ctx, e)
	}
}

func TestQueueRotatesAmongReadyAccounts(t *testing.T) {
	q := NewQueue(nil, DefaultQueueConfig())
	for i, sender := range []string{"c", "c", "a", "a", "b", "b"} {
		e := &QueueEntry{ID: int64(i + 1), MemberDID: sender}
		if i == 2 {
			e.ScheduledFor = time.Now().Add(time.Hour)
		}
		if err := q.Enqueue(e); err != nil {
			t.Fatal(err)
		}
	}
	var last string
	for _, want := range []int64{4, 5, 1, 6, 2} {
		e := q.takeReady(time.Now(), last)
		if e == nil || e.ID != want {
			t.Fatalf("got %+v, want delivery %d", e, want)
		}
		last = e.MemberDID
	}
	if q.takeReady(time.Now(), last) != nil || q.Depth() != 1 {
		t.Fatal("scheduled delivery should still be waiting")
	}
}
