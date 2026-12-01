// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Durable revoke-queue worker (chainlink #905/#906).
//
// Drains pending_revocations on a ticker. Each tick: claim every due
// row, POST /admin/revoke for each, delete on 2xx, bump backoff on
// non-2xx. The queue's existence — not best-effort inline POSTs — is
// what guarantees label-revoke is eventually consistent with member
// delete. See admin/atmosphere-mail/decisions/2026-05-28-durable-label-
// revocation.md for the design.

import (
	"context"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// GaugeSetter is the minimal Prometheus surface the worker needs to
// publish queue depth + oldest-age. Defined locally so the worker can
// be unit-tested without standing up prometheus.Registerer; in
// production this is satisfied by *prometheus.Gauge.
type GaugeSetter interface {
	Set(float64)
}

// RevokeClient is the labeler-revoke surface the worker drives.
// Satisfied by *LabelChecker.RevokeMember in production; tests inject
// a fake for full control over success/failure behavior.
type RevokeClient interface {
	RevokeMember(ctx context.Context, did, reason string) error
}

// RevokeWorkerConfig collects the dependencies + tuning knobs for the
// queue worker. Required: Store + Client. Tick and PerCallTimeout
// default to safe values when zero.
type RevokeWorkerConfig struct {
	Store          *relaystore.Store
	Client         RevokeClient
	Tick           time.Duration // default 30s
	PerCallTimeout time.Duration // default 10s
	Now            func() time.Time
}

// RevokeWorker drains pending_revocations on a ticker. One worker per
// relay process — SQLite's single-writer model + the queue's per-DID
// primary key keep the concurrency story trivial.
type RevokeWorker struct {
	store          *relaystore.Store
	client         RevokeClient
	tick           time.Duration
	perCallTimeout time.Duration
	now            func() time.Time

	// Metrics gauges — populated via SetMetrics. Nil-safe: a worker
	// constructed without metrics still drains correctly, just without
	// the operator-visible signal.
	depthGauge GaugeSetter
	ageGauge   GaugeSetter
}

// NewRevokeWorker constructs a worker. Defaults fill in for any zero
// fields in the config so the caller in cmd/relay can stay terse.
func NewRevokeWorker(cfg RevokeWorkerConfig) *RevokeWorker {
	tick := cfg.Tick
	if tick <= 0 {
		tick = 30 * time.Second
	}
	timeout := cfg.PerCallTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &RevokeWorker{
		store:          cfg.Store,
		client:         cfg.Client,
		tick:           tick,
		perCallTimeout: timeout,
		now:            nowFn,
	}
}

// SetMetrics wires the depth + oldest-age gauges. Optional — callers
// without Prometheus wired (tests, embedded usage) can skip this and
// the metric-publish code paths become inert.
func (w *RevokeWorker) SetMetrics(depth, age GaugeSetter) {
	w.depthGauge = depth
	w.ageGauge = age
}

// Run drives the worker until ctx is canceled. Each tick: refresh the
// metrics, then drain due rows. Refresh runs before drain so the
// gauge always reflects the depth the operator sees BEFORE the worker
// chewed through this batch — easier to reason about during incidents
// ("at 12:00:00, depth was 7") than the post-drain reading.
//
// Errors are logged but never propagated: a single transient labeler
// failure must not kill the worker, and the worker is single-tenant
// (no retry/restart supervisor above it).
func (w *RevokeWorker) Run(ctx context.Context) {
	t := time.NewTicker(w.tick)
	defer t.Stop()
	// First refresh immediately so /metrics doesn't show zero for a
	// full tick window after startup.
	w.refreshMetrics(ctx)
	w.drainOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.refreshMetrics(ctx)
			w.drainOnce(ctx)
		}
	}
}

// drainOnce processes every due row exactly once. Returns
// (processed, errs) for tests + log-line bookkeeping. A row that
// succeeds is removed; a row that fails has its attempt_count + backoff
// stamped and stays in the table.
//
// A slow labeler can't wedge the worker: each call is bounded by
// perCallTimeout, and a failing row gets bumped past the current tick
// rather than retried immediately. Worst case, a 10s-timeout labeler
// over N due rows takes ~N*10s — at the spec's 30s tick that's fine for
// the queue sizes we expect (single-digit DIDs deleted per day).
func (w *RevokeWorker) drainOnce(ctx context.Context) (processed, errs int) {
	rows, err := w.store.DueRevocations(ctx, w.now())
	if err != nil {
		log.Printf("revoke_worker.list_error: %v", err)
		return 0, 0
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return processed, errs
		}
		processed++
		if err := w.handleOne(ctx, row); err != nil {
			errs++
		}
	}
	return processed, errs
}

// handleOne POSTs /admin/revoke for one queue row and persists the
// outcome. Success → DeleteRevocation; failure → RecordRevocationFailure
// with the backoff schedule. Returns the call error (if any) so the
// caller can count failures for the per-tick log line.
func (w *RevokeWorker) handleOne(ctx context.Context, row relaystore.PendingRevocation) error {
	callCtx, cancel := context.WithTimeout(ctx, w.perCallTimeout)
	defer cancel()

	err := w.client.RevokeMember(callCtx, row.DID, row.Reason)
	if err == nil {
		if delErr := w.store.DeleteRevocation(ctx, row.DID); delErr != nil {
			// The labeler already revoked — re-trying the DELETE on
			// the next tick is safe (DeleteRevocation tolerates a
			// missing row) and the labeler endpoint is idempotent. Log
			// and continue.
			log.Printf("revoke_worker.delete_error: did=%s err=%v", loghash.ForLog(row.DID), delErr)
			return delErr
		}
		log.Printf("revoke_worker.success: did=%s reason=%q attempts=%d", loghash.ForLog(row.DID), row.Reason, row.AttemptCount+1)
		return nil
	}

	nextAttempt := row.AttemptCount + 1
	delay := revokeBackoff(nextAttempt)
	scheduled := w.now().Add(delay)
	if updateErr := w.store.RecordRevocationFailure(ctx, row.DID, nextAttempt, scheduled, err.Error()); updateErr != nil {
		// We failed to record the failure — log loudly. The row will
		// be retried on the next tick anyway because next_attempt_at
		// hasn't moved.
		log.Printf("revoke_worker.update_error: did=%s update=%v call=%v", loghash.ForLog(row.DID), updateErr, err)
		return err
	}
	log.Printf("revoke_worker.retry_scheduled: did=%s attempts=%d next_in=%s last_error=%v", loghash.ForLog(row.DID), nextAttempt, delay, err)
	return err
}

// refreshMetrics samples queue depth + oldest-age and writes them to
// the configured gauges. No-op when SetMetrics was never called.
func (w *RevokeWorker) refreshMetrics(ctx context.Context) {
	if w.depthGauge == nil && w.ageGauge == nil {
		return
	}
	count, oldestAge, err := w.store.CountPendingRevocations(ctx)
	if err != nil {
		log.Printf("revoke_worker.metrics_error: %v", err)
		return
	}
	if w.depthGauge != nil {
		w.depthGauge.Set(float64(count))
	}
	if w.ageGauge != nil {
		w.ageGauge.Set(float64(oldestAge))
	}
}

// revokeBackoff returns the retry delay for the given attempt count
// (post-increment). Pure function so the schedule is table-tested in
// isolation. Capped at 15m with no deadline — a stuck queue surfaces
// via the depth/age metric + operator alert, not via the worker
// giving up.
func revokeBackoff(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 30 * time.Second
	case attempt == 2:
		return 1 * time.Minute
	case attempt == 3:
		return 2 * time.Minute
	case attempt == 4:
		return 5 * time.Minute
	default:
		return 15 * time.Minute
	}
}
