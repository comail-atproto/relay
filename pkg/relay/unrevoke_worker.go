// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Durable unrevoke-queue worker (chainlink #1005).
//
// The mirror of revoke_worker.go: drains pending_unrevocations on a
// ticker. Each tick: claim every due row, POST /admin/unrevoke for
// each, delete on 2xx, bump backoff on non-2xx. The queue's existence
// -- not best-effort inline POSTs -- is what guarantees the tombstone
// is eventually cleared so a re-enrolled DID can accept its new
// attestation.

import (
	"context"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// UnrevokeClient is the labeler-unrevoke surface the worker drives.
// Satisfied by *LabelChecker.UnrevokeMember in production; tests inject
// a fake for full control over success/failure behavior.
type UnrevokeClient interface {
	UnrevokeMember(ctx context.Context, did, reason string) error
}

// UnrevokeWorkerConfig collects the dependencies + tuning knobs for the
// unrevoke queue worker. Required: Store + Client. Tick and
// PerCallTimeout default to safe values when zero.
type UnrevokeWorkerConfig struct {
	Store          *relaystore.Store
	Client         UnrevokeClient
	Tick           time.Duration // default 30s
	PerCallTimeout time.Duration // default 10s
	Now            func() time.Time
}

// UnrevokeWorker drains pending_unrevocations on a ticker. One worker
// per relay process -- same single-writer model as RevokeWorker.
type UnrevokeWorker struct {
	store          *relaystore.Store
	client         UnrevokeClient
	tick           time.Duration
	perCallTimeout time.Duration
	now            func() time.Time

	depthGauge GaugeSetter
	ageGauge   GaugeSetter
}

// NewUnrevokeWorker constructs a worker. Defaults fill in for any zero
// fields in the config so the caller in cmd/relay can stay terse.
func NewUnrevokeWorker(cfg UnrevokeWorkerConfig) *UnrevokeWorker {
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
	return &UnrevokeWorker{
		store:          cfg.Store,
		client:         cfg.Client,
		tick:           tick,
		perCallTimeout: timeout,
		now:            nowFn,
	}
}

// SetMetrics wires the depth + oldest-age gauges. Optional -- callers
// without Prometheus wired (tests, embedded usage) can skip this.
func (w *UnrevokeWorker) SetMetrics(depth, age GaugeSetter) {
	w.depthGauge = depth
	w.ageGauge = age
}

// Run drives the worker until ctx is canceled. Each tick: refresh the
// metrics, then drain due rows.
func (w *UnrevokeWorker) Run(ctx context.Context) {
	t := time.NewTicker(w.tick)
	defer t.Stop()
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
// (processed, errs) for tests + log-line bookkeeping.
func (w *UnrevokeWorker) drainOnce(ctx context.Context) (processed, errs int) {
	rows, err := w.store.DueUnrevocations(ctx, w.now())
	if err != nil {
		log.Printf("unrevoke_worker.list_error: %v", err)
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

// handleOne POSTs /admin/unrevoke for one queue row and persists the
// outcome. Success -> DeleteUnrevocation; failure ->
// RecordUnrevocationFailure with the backoff schedule.
func (w *UnrevokeWorker) handleOne(ctx context.Context, row relaystore.PendingUnrevocation) error {
	callCtx, cancel := context.WithTimeout(ctx, w.perCallTimeout)
	defer cancel()

	err := w.client.UnrevokeMember(callCtx, row.DID, row.Reason)
	if err == nil {
		if delErr := w.store.DeleteUnrevocation(ctx, row.DID); delErr != nil {
			log.Printf("unrevoke_worker.delete_error: did=%s err=%v", loghash.ForLog(row.DID), delErr)
			return delErr
		}
		log.Printf("unrevoke_worker.success: did=%s reason=%q attempts=%d", loghash.ForLog(row.DID), row.Reason, row.AttemptCount+1)
		return nil
	}

	nextAttempt := row.AttemptCount + 1
	delay := unrevokeBackoff(nextAttempt)
	scheduled := w.now().Add(delay)
	if updateErr := w.store.RecordUnrevocationFailure(ctx, row.DID, nextAttempt, scheduled, err.Error()); updateErr != nil {
		log.Printf("unrevoke_worker.update_error: did=%s update=%v call=%v", loghash.ForLog(row.DID), updateErr, err)
		return err
	}
	log.Printf("unrevoke_worker.retry_scheduled: did=%s attempts=%d next_in=%s last_error=%v", loghash.ForLog(row.DID), nextAttempt, delay, err)
	return err
}

// refreshMetrics samples queue depth + oldest-age and writes them to
// the configured gauges. No-op when SetMetrics was never called.
func (w *UnrevokeWorker) refreshMetrics(ctx context.Context) {
	if w.depthGauge == nil && w.ageGauge == nil {
		return
	}
	count, oldestAge, err := w.store.CountPendingUnrevocations(ctx)
	if err != nil {
		log.Printf("unrevoke_worker.metrics_error: %v", err)
		return
	}
	if w.depthGauge != nil {
		w.depthGauge.Set(float64(count))
	}
	if w.ageGauge != nil {
		w.ageGauge.Set(float64(oldestAge))
	}
}

// unrevokeBackoff returns the retry delay for the given attempt count
// (post-increment). Same schedule as revokeBackoff -- a stuck unrevoke
// surfaces via the depth/age metric + operator alert, not via the
// worker giving up.
func unrevokeBackoff(attempt int) time.Duration {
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
