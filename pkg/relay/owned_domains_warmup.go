// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"log"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// OwnedDomainsWarmer warms the operator's owned sending identities to the
// seed inboxes under a single lifecycle. It collapses what used to be two
// separate warming subsystems — "operator warmup" (the relay's own shared
// platform domain) and "member warmup" (per-DID warming) — into ONE
// owned-domains warming model. Both are warming of owned domains; the
// member-vs-operator split and the multi-tenant per-arbitrary-member
// abstraction are gone.
//
// The warmer owns two lanes, each preserving its distinct cadence, DKIM
// signing, gates, and delivery routing exactly as before (behavior-preserving
// for actual sends):
//
//  1. Shared-platform batch lane — the operator relay domain (e.g.
//     comail.at), warmed in a batch to ALL active seeds every BatchInterval
//     (default 6h), single-domain DKIM with the operator keys, deploy-paced
//     via a persisted last-batch-send state file, and pauseable via the
//     shared-platform pause control. Sends are recorded with kind
//     shared_platform and the synthetic did:operator: identity. (Formerly
//     "operator warmup"; chainlink #569a.)
//
//  2. Our-domain drip lane — each configured operator/cooperative-owned DID
//     is warmed in a drip of ONE send per
//     DripInterval (default 20min + Jitter), dual-domain DKIM (the owned
//     domain + the operator domain), with the pause + send-test eligibility
//     gates. Sends are recorded with kind our_domain and the real member DID
//     as sender_did. (Formerly "member warmup"; chainlink #219/#1356.)
//
// The two lanes keep distinct cadences and DKIM because they warm distinct
// owned identities with distinct reputation profiles; unifying them under one
// scheduler does not change the sends themselves. The multi-tenant "member
// warmup" abstraction (per-arbitrary-member enrollment, fairness rotation
// across N enrolled members with enrollment-timestamp boosting) is dropped:
// the owned-DID set is a fixed operator configuration, warmed round-robin.
type OwnedDomainsWarmer struct {
	sender *WarmupSender

	// our-domain drip lane
	ownedDIDs    []string
	dripInterval time.Duration
	dripJitter   time.Duration

	// shared-platform batch lane
	batchInterval  time.Duration
	batchStatePath string
	batchGrace     time.Duration
	pauseControl   *SharedPlatformPauseControl

	now func() time.Time

	mu         sync.Mutex
	cancelFunc context.CancelFunc
	// generation prevents a cancelled loop from clearing a later Start's
	// cancellation handle.
	generation uint64

	// dripNext is the round-robin cursor for the drip lane. Only touched from
	// runDripLoop (a single goroutine), so it needs no lock.
	dripNext int
}

// OwnedDomainsWarmerConfig configures the warmer. Each lane is enabled by its
// non-zero/non-empty config: BatchInterval > 0 enables the shared-platform
// batch lane; len(OurDomainDIDs) > 0 enables the our-domain drip lane.
type OwnedDomainsWarmerConfig struct {
	Sender *WarmupSender

	// OurDomainDIDs are the operator/cooperative-owned DIDs to drip-warm on
	// the ~20min cadence (today: Scott's PDS). Empty disables the drip lane.
	OurDomainDIDs []string

	// DripInterval / DripJitter tune the drip cadence. Defaults 20min / 10min
	// — preserving the former member-warmup cadence exactly so the same
	// domains warm at the same cadence.
	DripInterval time.Duration
	DripJitter   time.Duration

	// BatchInterval is the shared-platform batch cadence. Default 6h. 0
	// disables the batch lane (preserving OPWARMUP_INTERVAL=off semantics).
	BatchInterval time.Duration

	// BatchStatePath is the deploy-pacing state file for the batch lane
	// (typically StateDir/ownedDomainsBatchStateFilename). Empty disables
	// deploy-pacing (the batch fires on start). The on-disk filename is kept
	// stable across the rename so existing installs keep their pacing state.
	BatchStatePath string

	// BatchGrace is the startup grace before the first batch, so the SMTP
	// listener + queue are fully up. Default 30s.
	BatchGrace time.Duration

	// Now overrides time.Now for tests; defaults to time.Now.
	Now func() time.Time
}

// NewOwnedDomainsWarmer builds a warmer from cfg. Drip/batch cadences default
// to the former member/operator warmup values when zero (drip 20min + 10min
// jitter, batch 6h). BatchGrace is NOT defaulted: 0 means no startup grace
// (used by tests); production wiring passes 30s explicitly, preserving the
// former operator-warmup startup grace.
func NewOwnedDomainsWarmer(cfg OwnedDomainsWarmerConfig) *OwnedDomainsWarmer {
	dripInterval := cfg.DripInterval
	if dripInterval == 0 {
		dripInterval = 20 * time.Minute
	}
	dripJitter := cfg.DripJitter
	if dripJitter == 0 {
		dripJitter = 10 * time.Minute
	}
	batchGrace := cfg.BatchGrace
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	w := &OwnedDomainsWarmer{
		sender:         cfg.Sender,
		ownedDIDs:      cfg.OurDomainDIDs,
		dripInterval:   dripInterval,
		dripJitter:     dripJitter,
		batchInterval:  cfg.BatchInterval,
		batchStatePath: cfg.BatchStatePath,
		batchGrace:     batchGrace,
		now:            now,
	}
	if cfg.BatchInterval > 0 {
		w.pauseControl = NewSharedPlatformPauseControl(&atomic.Bool{})
	}
	return w
}

// Start begins both warming lanes. Safe to call multiple times; subsequent
// calls are no-ops if already running. If a prior loop's parent context was
// cancelled out from under it (without an explicit Stop), the stale loop's
// exit is ignored via the generation check, so this relaunches cleanly with
// the new context. Lanes that are disabled by config (no owned DIDs, or
// BatchInterval==0) are not started.
func (w *OwnedDomainsWarmer) Start(ctx context.Context) {
	w.mu.Lock()
	if w.cancelFunc != nil {
		w.mu.Unlock()
		return
	}
	w.generation++
	ctx, w.cancelFunc = context.WithCancel(ctx)
	gen := w.generation
	hasBatch := w.batchInterval > 0
	hasDrip := len(w.ownedDIDs) > 0
	w.mu.Unlock()

	if hasBatch {
		go w.runBatchLoop(ctx, gen)
		// NOTE: the "opwarmup.batch_complete" / "opwarmup.*" log prefixes are
		// kept verbatim from the former operator-warmup goroutine — the
		// comail-log-audit.sh cron-heartbeat rule matches "opwarmup.batch_complete"
		// as a substring, so renaming the prefix would silently break that
		// alerting. The on-disk concept is owned-domains warming; the log tag
		// is a stable telemetry contract.
		log.Printf("owned_domains.batch: interval=%s grace=%s seeds=%d state=%s (heartbeat=opwarmup.batch_complete)",
			w.batchInterval, w.batchGrace, w.sender.SeedCount(), w.batchStatePath)
	}
	if hasDrip {
		go w.runDripLoop(ctx, gen)
		log.Printf("owned_domains.drip: interval=%s jitter=%s owned_dids=%d",
			w.dripInterval, w.dripJitter, len(w.ownedDIDs))
	}
}

// Stop halts both warming lanes. Idempotent.
func (w *OwnedDomainsWarmer) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancelFunc == nil {
		return
	}
	w.cancelFunc()
	w.cancelFunc = nil
	log.Printf("owned_domains: stopped")
}

// PauseControl returns the shared-platform batch lane's pause control, or nil
// if the batch lane is disabled. The admin dashboard toggles it via
// /admin/warmup/scheduler/toggle. Pausing affects ONLY the shared-platform
// batch lane; the our-domain drip lane is not pauseable (preserving the
// former member-warmup behavior: the drip runs whenever owned DIDs are
// configured).
func (w *OwnedDomainsWarmer) PauseControl() *SharedPlatformPauseControl {
	return w.pauseControl
}

// BatchInterval returns the configured shared-platform batch cadence (0 if
// the batch lane is disabled). Used by the dashboard's Scheduler panel.
func (w *OwnedDomainsWarmer) BatchInterval() time.Duration {
	return w.batchInterval
}

// LastBatchSent reads the persisted last-batch-send time for the dashboard's
// Scheduler panel. Returns (zero, false) when no batch has run yet or the
// batch lane / state file is disabled. Mirrors the former readOpwarmupLast
// wiring.
func (w *OwnedDomainsWarmer) LastBatchSent() (time.Time, bool) {
	if w.batchStatePath == "" {
		return time.Time{}, false
	}
	return readOwnedDomainsBatchLast(w.batchStatePath)
}

// runBatchLoop is the shared-platform batch lane. Transplanted verbatim from
// the former inline operator-warmup goroutine in cmd/relay/admin.go: 30s
// startup grace, deploy-pacing wait, ticker, pause check, batch send, and
// last-batch-send state persistence. Behavior-preserving.
func (w *OwnedDomainsWarmer) runBatchLoop(ctx context.Context, gen uint64) {
	defer func() {
		w.mu.Lock()
		// A stale exit must leave the current run cancellable.
		if w.generation == gen {
			w.cancelFunc = nil
		}
		w.mu.Unlock()
	}()

	// Startup grace so the SMTP listener + queue are fully up.
	select {
	case <-ctx.Done():
		return
	case <-time.After(w.batchGrace):
	}

	// Deploy-pacing (chainlink #1239): warming is time-based, not
	// restart-based. If the last batch was sent less than one interval ago
	// (persisted across restarts), wait out only the remainder — so a deploy
	// neither re-fires an immediate batch nor, under frequent deploys, resets
	// the clock and starves warming. No record / overdue / clock-skew → fire
	// now.
	if w.batchStatePath != "" {
		last, lastOK := readOwnedDomainsBatchLast(w.batchStatePath)
		if wait := ownedDomainsBatchStartupWait(last, lastOK, w.batchInterval, w.now()); wait > 0 {
			log.Printf("opwarmup.startup_deferred: last_sent %s ago, waiting %s before first batch (deploy-pacing)",
				time.Since(last).Round(time.Second), wait.Round(time.Second))
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}

	ticker := time.NewTicker(w.batchInterval)
	defer ticker.Stop()
	for {
		if w.pauseControl != nil && w.pauseControl.IsPaused() {
			log.Printf("opwarmup.skipped_paused: pause via /admin/warmup")
		} else if res, err := w.sender.SendOperatorBatch(ctx); err != nil {
			log.Printf("opwarmup.batch_error: err=%v", err)
		} else {
			// Heartbeat: comail-log-audit.sh matches "opwarmup.batch_complete"
			// as a cron-heartbeat substring. Keep this prefix stable.
			log.Printf("opwarmup.batch_complete: sent=%d failed=%d", res.Sent, res.Failed)
			if w.batchStatePath != "" {
				writeOwnedDomainsBatchLast(w.batchStatePath, w.now())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runDripLoop is the our-domain drip lane. Transplanted from the former
// WarmupScheduler.loop: each tick waits DripInterval + [0, Jitter) then drips
// one warmup send for one owned DID to one random seed. The multi-tenant
// candidate-listing / fairness-selection machinery is replaced by a static
// round-robin over the configured owned-DID set.
func (w *OwnedDomainsWarmer) runDripLoop(ctx context.Context, gen uint64) {
	defer func() {
		w.mu.Lock()
		if w.generation == gen {
			w.cancelFunc = nil
		}
		w.mu.Unlock()
	}()

	for {
		wait := w.dripInterval + time.Duration(rand.Int64N(int64(w.dripJitter)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			w.tickDrip(ctx)
		}
	}
}

// tickDrip drips one warmup send for the next owned DID (round-robin) to one
// random seed. Mirrors the former WarmupScheduler.tick, minus the
// multi-tenant candidate listing / fairness selection.
func (w *OwnedDomainsWarmer) tickDrip(ctx context.Context) {
	if len(w.ownedDIDs) == 0 {
		return
	}
	seedCount := w.sender.SeedCount()
	if seedCount == 0 {
		return
	}

	picked := w.selectOwnedDomain(w.ownedDIDs)
	recipientIdx := rand.IntN(seedCount)

	result, err := w.sender.SendOne(ctx, picked, recipientIdx)
	if err != nil {
		log.Printf("owned_domains.drip: did=%s error=%v", loghash.ForLog(picked), err)
		return
	}
	if result.Sent > 0 {
		log.Printf("owned_domains.drip: did=%s seed=%d sent=1", loghash.ForLog(picked), recipientIdx)
	}
	if result.Failed > 0 {
		log.Printf("owned_domains.drip: did=%s seed=%d failed=1 errors=%v", loghash.ForLog(picked), recipientIdx, result.Errors)
	}
}

// selectOwnedDomain round-robins across the configured owned-DID set,
// advancing the cursor on each call. With a single owned DID it returns
// that DID every tick — identical
// to the former member-warmup behavior, where the fairness rotation over a
// one-element candidate list always picked it. The multi-tenant fairness
// machinery (enrollment-timestamp boosting, per-member last-warmed tracking)
// is intentionally gone: the owned-DID set is a fixed operator configuration,
// not an enrollment pool. Exported so tests can pin the rotation invariant.
func (w *OwnedDomainsWarmer) selectOwnedDomain(dids []string) string {
	if len(dids) == 0 {
		return ""
	}
	pick := dids[w.dripNext%len(dids)]
	w.dripNext++
	return pick
}

// SelectOwnedDomain is the test/diagnostic entry point for the round-robin
// cursor. It picks the next owned DID and advances the cursor. Call with the
// configured owned-DID set to verify rotation.
func (w *OwnedDomainsWarmer) SelectOwnedDomain(dids []string) string {
	return w.selectOwnedDomain(dids)
}

// SharedPlatformPauseControl exposes the shared-platform batch lane's pause
// state to the admin UI without giving the UI ownership of the warmer
// goroutine. The UI calls Pause()/Resume()/IsPaused() on this handle; the
// batch loop reads the same *atomic.Bool. (Formerly OperatorWarmupPauseControl;
// renamed to match the shared_platform identity kind. Semantics unchanged.)
type SharedPlatformPauseControl struct {
	paused *atomic.Bool
}

// NewSharedPlatformPauseControl wraps the given pause flag for UI use.
func NewSharedPlatformPauseControl(paused *atomic.Bool) *SharedPlatformPauseControl {
	return &SharedPlatformPauseControl{paused: paused}
}

// Pause stops the batch lane from firing batches. Idempotent.
func (c *SharedPlatformPauseControl) Pause() {
	if c.paused != nil {
		c.paused.Store(true)
	}
}

// Resume clears the pause flag. Idempotent.
func (c *SharedPlatformPauseControl) Resume() {
	if c.paused != nil {
		c.paused.Store(false)
	}
}

// IsPaused reports the current pause state.
func (c *SharedPlatformPauseControl) IsPaused() bool {
	if c.paused == nil {
		return false
	}
	return c.paused.Load()
}
