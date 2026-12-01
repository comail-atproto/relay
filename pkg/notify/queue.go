// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// DeliverFunc sends one queued notification. Return nil on success; errors are
// recorded and retried with backoff until the row dead-letters.
type DeliverFunc func(ctx context.Context, n relaystore.Notification) error

// Retry delay is min(base * 2^attempts, cap), followed by symmetric jitter.
const (
	DefaultBackoffBase    = 60 * time.Second
	DefaultBackoffCap     = time.Hour
	DefaultJitterFraction = 0.10 // ±10%
	DefaultBatchLimit     = 50
)

// QueueWorker drains ready notifications. Run only one per store: claiming
// reads rows without reserving them, so concurrent workers can duplicate sends.
// Run blocks until cancellation; delivery errors do not stop later ticks.
type QueueWorker struct {
	store          *relaystore.Store
	deliver        DeliverFunc
	tickInterval   time.Duration
	backoffBase    time.Duration
	backoffCap     time.Duration
	jitterFraction float64
	batchLimit     int
	rng            *rand.Rand
	// nowFn is swappable for deterministic tests. Defaults to time.Now.
	nowFn func() time.Time
}

// NewQueueWorker uses the default retry schedule and batch limit.
func NewQueueWorker(store *relaystore.Store, deliver DeliverFunc, tickInterval time.Duration) *QueueWorker {
	return &QueueWorker{
		store:          store,
		deliver:        deliver,
		tickInterval:   tickInterval,
		backoffBase:    DefaultBackoffBase,
		backoffCap:     DefaultBackoffCap,
		jitterFraction: DefaultJitterFraction,
		batchLimit:     DefaultBatchLimit,
		// Retry jitter needs independent delays, not cryptographic randomness.
		rng:   rand.New(rand.NewSource(time.Now().UnixNano())),
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// NowFnForTest overrides the worker's clock. Exposed for tests in
// other packages that need to drive RunOnce across simulated backoff
// windows without wall-clock sleeps. Production code should leave the
// default in place.
func (q *QueueWorker) NowFnForTest(at time.Time) {
	q.nowFn = func() time.Time { return at }
}

// Run drains immediately and on each tick until cancellation. It returns
// ctx.Err() on cancellation, or an error for a non-positive tick interval.
// Delivery and store failures are logged without stopping the worker.
func (q *QueueWorker) Run(ctx context.Context) error {
	if q.tickInterval <= 0 {
		return fmt.Errorf("queue worker: tickInterval must be > 0")
	}
	ticker := time.NewTicker(q.tickInterval)
	defer ticker.Stop()

	q.RunOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			q.RunOnce(ctx)
		}
	}
}

// RunOnce delivers a batch of ready rows and records outcomes. A delivery
// failure does not prevent attempts on the remaining rows.
func (q *QueueWorker) RunOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := q.nowFn().Unix()
	claimed, err := q.store.ClaimPendingNotifications(ctx, now, q.batchLimit)
	if err != nil {
		log.Printf("notify.queue.claim_error: error=%v", err)
		return
	}
	for _, n := range claimed {
		// Re-check ctx between deliveries so a shutdown doesn't block
		// behind a slow SMTP call at the end of a large batch.
		if ctx.Err() != nil {
			return
		}
		q.deliverOne(ctx, n)
	}
}

// deliverOne invokes the delivery function for one row and records the
// outcome. On success the row is DELETEd from the queue; on failure
// the retry schedule applies (or the row dead-letters if the cap is
// reached — handled inside MarkNotificationAttempted).
func (q *QueueWorker) deliverOne(ctx context.Context, n relaystore.Notification) {
	err := q.deliver(ctx, n)
	if err == nil {
		if mErr := q.store.MarkNotificationAttempted(ctx, n.ID, true, 0, ""); mErr != nil {
			log.Printf("notify.queue.mark_success_error: id=%d error=%v", n.ID, mErr)
		}
		log.Printf("notify.queue.delivered: id=%d kind=%s recipient=%s attempts=%d", n.ID, n.Kind, loghash.Recipient(n.Recipient), n.Attempts+1)
		return
	}

	// Use the pre-increment attempt count for backoff; the store increments
	// attempts when recording this failure.
	backoff := q.computeBackoffSeconds(n.Attempts)
	log.Printf("notify.queue.deliver_failed: id=%d kind=%s recipient=%s attempts=%d next_retry_in=%ds error=%v",
		n.ID, n.Kind, loghash.Recipient(n.Recipient), n.Attempts+1, backoff, err)
	if mErr := q.store.MarkNotificationAttempted(ctx, n.ID, false, backoff, err.Error()); mErr != nil {
		log.Printf("notify.queue.mark_fail_error: id=%d error=%v", n.ID, mErr)
	}
}

// computeBackoffSeconds doubles the base delay per previous failed attempt,
// caps it, then adds symmetric jitter. Zero attempts schedules the first retry.
func (q *QueueWorker) computeBackoffSeconds(attempts int) int {
	delay := q.backoffBase
	for i := 0; i < attempts && delay < q.backoffCap; i++ {
		delay *= 2
	}
	if delay > q.backoffCap {
		delay = q.backoffCap
	}
	// Symmetric jitter: [1-f, 1+f]. Using the full 2f span avoids a
	// systematic skew either direction.
	if q.jitterFraction > 0 {
		jitter := (q.rng.Float64()*2 - 1) * q.jitterFraction
		delay = time.Duration(float64(delay) * (1 + jitter))
	}
	secs := int(delay / time.Second)
	if secs < 1 {
		secs = 1
	}
	return secs
}
