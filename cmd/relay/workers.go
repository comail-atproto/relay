// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type workerDeps struct {
	ctx             context.Context
	cfg             *RelayConfig
	store           *relaystore.Store
	metrics         *relay.Metrics
	ospreyEnforcer  *relay.OspreyEnforcer
	ospreyEmitter   *osprey.Emitter
	rateLimiter     *relay.RateLimiter
	labelChecker    *relay.LabelChecker
	memberHashCache *relay.MemberHashCache
	spool           *relay.Spool
	// A nil reminder mailer skips reminders; a nil executed mailer skips only
	// completion mail, not deletion.
}

// startBackgroundWorkers launches maintenance with panic recovery. Most workers
// stop on deps.ctx; enrollment cleanup and orphan checks run until process exit.
func startBackgroundWorkers(deps workerDeps) {
	ctx := deps.ctx
	store := deps.store
	metrics := deps.metrics

	if deps.ospreyEnforcer != nil {
		ospreyEnforcer := deps.ospreyEnforcer
		relay.GoSafe("osprey.cache_snapshot", func() {
			t := time.NewTicker(60 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					if err := ospreyEnforcer.Snapshot(); err != nil {
						log.Printf("osprey.cache.snapshot_error_on_shutdown: %v", err)
					}
					return
				case <-t.C:
					if err := ospreyEnforcer.Snapshot(); err != nil {
						log.Printf("osprey.cache.snapshot_error: %v", err)
					}
				}
			}
		})
	}

	if deps.ospreyEmitter.Enabled() {
		ospreyEmitter := deps.ospreyEmitter
		relay.GoSafe("osprey.replayer", func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					n, failed, err := ospreyEmitter.ReplaySpool(ctx)
					if err != nil {
						log.Printf("osprey.replay.error: %v", err)
						continue
					}
					if n > 0 || failed > 0 {
						log.Printf("osprey.replay: replayed=%d failed=%d", n, failed)
					}
				}
			}
		})
	}

	relay.GoSafe("sqlite.stats", func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ps := store.SampleStats()
				metrics.SetSQLiteStats(ps.OpenConnections, ps.InUse, ps.Idle, ps.WaitCount, ps.WaitDurationSecond)
			}
		}
	})

	// Fail queued messages older than five minutes when their spool entry is missing.
	const orphanMinAge = 5 * time.Minute
	spool := deps.spool
	relay.GoSafe("orphan_reconcile", func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for range t.C {
			ids, err := store.ListQueuedMessageIDsOlderThan(context.Background(), orphanMinAge, 500)
			if err != nil {
				log.Printf("orphan_reconcile: list_error=%v", err)
				continue
			}
			closed := 0
			for _, id := range ids {
				if spool.Exists(id) {
					continue
				}
				if err := store.UpdateMessageStatus(context.Background(), id, relaystore.MsgFailed, 0); err != nil {
					log.Printf("orphan_reconcile: update_error id=%d error=%v", id, err)
					continue
				}
				closed++
				metrics.OrphanReconciled.Inc()
			}
			if closed > 0 {
				log.Printf("orphan_reconcile: scanned=%d closed=%d", len(ids), closed)
			}
		}
	})

	relay.GoSafe("member_hash_refresh", func() {
		deps.memberHashCache.PeriodicRebuild(ctx, 60*time.Second)
	})

	// Update member gauges immediately and again in the hourly cleanup.
	updateMemberMetrics := func() {
		active, suspended, pending, err := store.MemberCountsByStatus(context.Background())
		if err != nil {
			log.Printf("metrics.member_count_error: %v", err)
			return
		}
		metrics.MembersTotal.WithLabelValues("active").Set(float64(active))
		metrics.MembersTotal.WithLabelValues("suspended").Set(float64(suspended))
		metrics.MembersTotal.WithLabelValues("pending").Set(float64(pending))

		// Lifetime gauges survive message purges and member deletion.
		if ls, err := store.LifetimeStats(context.Background()); err != nil {
			log.Printf("metrics.lifetime_stats_error: %v", err)
		} else {
			metrics.LifetimeSignups.Set(float64(ls.Signups))
			metrics.LifetimeMessagesSent.Set(float64(ls.MessagesSent))
		}
	}
	updateMemberMetrics()

	cfg := deps.cfg
	ospreyEnforcer := deps.ospreyEnforcer
	relay.GoSafe("health.probe", func() {
		initialDelay := time.NewTimer(10 * time.Second)
		defer initialDelay.Stop()
		select {
		case <-ctx.Done():
			return
		case <-initialDelay.C:
		}

		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		probe := func() {
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()

			if cfg.LabelerURL != "" {
				req, err := http.NewRequestWithContext(probeCtx, http.MethodGet,
					cfg.LabelerURL+"/xrpc/com.atproto.label.queryLabels?uriPatterns=did:plc:healthprobe", nil)
				if err != nil {
					metrics.LabelerReachable.Set(0)
				} else if resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req); err != nil {
					metrics.LabelerReachable.Set(0)
				} else {
					resp.Body.Close()
					metrics.LabelerReachable.Set(1)
				}
			}

			if ospreyEnforcer != nil {
				if ospreyEnforcer.Reachable() {
					metrics.OspreyReachable.Set(1)
				} else {
					req, _ := http.NewRequestWithContext(probeCtx, http.MethodGet,
						cfg.OspreyURL+"/entities/labels?entity_id=did:plc:healthprobe&entity_type=SenderDID", nil)
					if resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req); err != nil {
						metrics.OspreyReachable.Set(0)
					} else {
						resp.Body.Close()
						metrics.OspreyReachable.Set(1)
					}
				}
			}
		}

		probe()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				probe()
			}
		}
	})

	rateLimiter := deps.rateLimiter
	labelChecker := deps.labelChecker
	relay.GoSafe("rate_counter.cleanup", func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().UTC().Add(-48 * time.Hour)
				deleted, err := rateLimiter.Cleanup(ctx, cutoff)
				if err != nil {
					log.Printf("rate cleanup: %v", err)
				} else if deleted > 0 {
					log.Printf("rate cleanup: deleted %d old counters", deleted)
				}

				if evicted := labelChecker.CleanExpired(); evicted > 0 {
					log.Printf("label cache cleanup: evicted %d expired entries", evicted)
				}

				if ospreyEnforcer != nil {
					if evicted := ospreyEnforcer.CleanExpired(); evicted > 0 {
						log.Printf("osprey cache cleanup: evicted %d expired entries", evicted)
					}
				}

				updateMemberMetrics()

				msgCutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
				purged, err := store.PurgeOldMessages(ctx, msgCutoff)
				if err != nil {
					log.Printf("message purge: %v", err)
				} else if purged > 0 {
					log.Printf("message purge: deleted %d old messages", purged)
				}

				// Inbound messages contain raw addresses and headers. Apply the same
				// 30-day retention as outbound messages.
				inboundPurged, err := store.PurgeOldInboundMessages(ctx, msgCutoff)
				if err != nil {
					log.Printf("inbound purge: %v", err)
				} else if inboundPurged > 0 {
					log.Printf("inbound purge: deleted %d old inbound messages", inboundPurged)
				}

			}
		}
	})
}
