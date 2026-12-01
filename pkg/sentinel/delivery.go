// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Durable alert-delivery dispatcher. The Engine calls RetryPass at the
// top of each runTick and FireAndForget right after a new alert is
// persisted; the alerter package keeps the durable-queue semantics —
// rows stay 'pending' until either a 2xx response flips them to
// 'delivered' or attempts hit MaxAttempts and the row is marked
// 'failed'. Receivers can scan /admin/sentinel/alerts to see anything
// the webhook never reached, satisfying the decision doc's mitigation
// for "Webhook delivery failure".

import (
	"context"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// AlertDeliveryStore is the subset of *relaystore.Store the dispatcher
// touches. Narrowed to an interface so tests can substitute a fake
// without standing up a SQLite database when the assertion is purely
// about retry control flow (the integration tests in webhook_test.go
// still use the real store).
type AlertDeliveryStore interface {
	ListPendingSentinelAlerts(ctx context.Context, limit int) ([]relaystore.SentinelAlert, error)
	UpdateSentinelAlertDeliveryStatus(ctx context.Context, id int64, status string, attempts int64, lastErr string) error
}

type alertSender interface {
	Send(context.Context, relaystore.SentinelAlert) error
}

// Dispatcher owns the retry loop and the fire-and-forget hook. Safe
// for concurrent use; Engine constructs one at startup and shares it
// across the tick loop and the alerter call sites.
type Dispatcher struct {
	store       AlertDeliveryStore
	sender      alertSender
	maxAttempts int64
	metrics     *Metrics
}

// NewDispatcher wires the store + sender + attempt ceiling. maxAttempts
// of 0 falls back to 3 (the decision-doc default). A nil sender is
// permitted — see RetryPass for the early-exit semantics.
func NewDispatcher(store AlertDeliveryStore, sender alertSender, maxAttempts int64, metrics *Metrics) *Dispatcher {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	return &Dispatcher{
		store:       store,
		sender:      sender,
		maxAttempts: maxAttempts,
		metrics:     metrics,
	}
}

// MaxAttempts reports the per-alert delivery ceiling. Exposed for
// metrics labels and the admin endpoint's "attempts of N" rendering.
func (d *Dispatcher) MaxAttempts() int64 {
	if d == nil {
		return 0
	}
	return d.maxAttempts
}

// RetryPassBudget caps the wall-clock RetryPass consumes inside one
// tick. Deliberately a small fraction of the tick budget (45s by
// default) so even a hung receiver can't starve the per-profile
// evaluation pass that runs after RetryPass in the same tick. Each
// per-attempt Send is independently capped by AttemptTimeout (5s),
// so the worst case is RetryPassBudget / AttemptTimeout attempts
// (≈4) burning into the budget before profile work begins.
const RetryPassBudget = 20 * time.Second

// RetryPass scans the pending-alert queue and attempts each row once.
// Called from runTick at the top of every tick — cheap when the queue
// is empty (one indexed COUNT against a partial index). When the
// sender is nil (no webhook URL configured), the pass returns
// immediately so rows stay 'pending' in the durable queue: a webhook
// configured later will pick them up. The doc's "admin UI always
// shows all alerts regardless of webhook status" assumes nothing
// silently writes 'failed' just because delivery is unconfigured.
//
// Wall-clock is bounded by RetryPassBudget; alerts that don't fit
// in this pass surface on the next tick. The bound is independent
// of the caller's tick context so the per-profile evaluation pass
// always gets its share of the tick budget.
func (d *Dispatcher) RetryPass(ctx context.Context) {
	if d == nil || d.store == nil {
		return
	}
	if d.sender == nil {
		return
	}
	passCtx, cancel := context.WithTimeout(ctx, RetryPassBudget)
	defer cancel()
	const batchLimit = 100
	pending, err := d.store.ListPendingSentinelAlerts(passCtx, batchLimit)
	if err != nil {
		log.Printf("sentinel.delivery.list_pending_error: %v", err)
		if d.metrics != nil {
			d.metrics.WebhookDelivery.WithLabelValues("error").Inc()
		}
		return
	}
	for i := range pending {
		select {
		case <-passCtx.Done():
			return
		default:
		}
		d.attempt(passCtx, pending[i])
	}
}

// FireAndForget runs one attempt in a background goroutine so
// PersistFires' caller (the engine's per-profile loop) never blocks
// on a slow receiver. Spawned attempts inherit a fresh context bound
// to a 15s deadline — RetryPass will pick the row up on the next tick
// if the spawned attempt is still in flight when the calling tick
// returns.
//
// The store column update from the spawned attempt happens via the
// same UpdateSentinelAlertDeliveryStatus call the retry loop uses,
// so concurrent updates are last-write-wins on (status, attempts).
// In the worst case the row is marked delivered by the spawned
// attempt after RetryPass already bumped attempts — a benign extra
// HTTP POST, no data corruption.
func (d *Dispatcher) FireAndForget(ctx context.Context, alert relaystore.SentinelAlert) {
	if d == nil || d.sender == nil {
		return
	}
	go func() {
		bgCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		d.attempt(bgCtx, alert)
	}()
}

// attempt runs one delivery attempt and persists the outcome. Wraps
// errors with the alert id so logs are greppable; folds metrics into
// the appropriate outcome bucket. Never panics on a nil dispatcher /
// nil sender — callers above already gate but this is the bottom of
// the recursion.
func (d *Dispatcher) attempt(ctx context.Context, alert relaystore.SentinelAlert) {
	if d == nil || d.sender == nil || d.store == nil {
		return
	}
	// A persisted review also fences batches selected before it committed.
	// An HTTP request already in flight cannot be recalled.
	if reviews, ok := d.store.(interface {
		SentinelAlertReviewed(context.Context, int64) (bool, error)
	}); ok {
		reviewed, err := reviews.SentinelAlertReviewed(ctx, alert.ID)
		if err != nil {
			log.Printf("sentinel.delivery.review_check_error: alert=%d error=%v", alert.ID, err)
			return
		}
		if reviewed {
			return
		}
	}
	attempts := alert.DeliveryAttempts + 1
	timer := time.Now()
	err := d.sender.Send(ctx, alert)
	if d.metrics != nil {
		d.metrics.WebhookDuration.Observe(time.Since(timer).Seconds())
	}
	if err == nil {
		if uerr := d.store.UpdateSentinelAlertDeliveryStatus(ctx, alert.ID, relaystore.SentinelDeliveryDelivered, attempts, ""); uerr != nil {
			log.Printf("sentinel.delivery.persist_delivered_error: alert=%d error=%v", alert.ID, uerr)
		}
		if d.metrics != nil {
			d.metrics.WebhookDelivery.WithLabelValues("ok").Inc()
		}
		return
	}
	// Delivery failed — decide whether to exhaust or stay pending.
	status := relaystore.SentinelDeliveryPending
	outcome := "failed"
	if attempts >= d.maxAttempts {
		status = relaystore.SentinelDeliveryFailed
		outcome = "exhausted"
	}
	if uerr := d.store.UpdateSentinelAlertDeliveryStatus(ctx, alert.ID, status, attempts, err.Error()); uerr != nil {
		log.Printf("sentinel.delivery.persist_failed_error: alert=%d error=%v", alert.ID, uerr)
	}
	if d.metrics != nil {
		d.metrics.WebhookDelivery.WithLabelValues(outcome).Inc()
	}
	log.Printf("sentinel.delivery.attempt_failed: alert=%d attempts=%d status=%s error=%v",
		alert.ID, attempts, status, err)
}
