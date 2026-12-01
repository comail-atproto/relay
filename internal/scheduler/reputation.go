// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// ReputationScheduler reevaluates existing accounts without DNS re-verification.
// It runs immediately at startup and once a minute thereafter. A bounded pass
// resumes after its last attempted DID, so a slow relay cannot starve later DIDs.
// Restarting repeats the traversal safely: label reconciliation is idempotent.
// Run and RunOnce must not be called concurrently.
type ReputationScheduler struct {
	manager *label.Manager
	store   *store.Store
	metrics *label.ReputationMetrics
	cursor  string
	tick    time.Duration
	budget  time.Duration
}

func NewReputationScheduler(manager *label.Manager, st *store.Store, metrics *label.ReputationMetrics) *ReputationScheduler {
	return &ReputationScheduler{manager: manager, store: st, metrics: metrics, tick: time.Minute, budget: 45 * time.Second}
}

func (s *ReputationScheduler) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("reputation sweep incomplete", "err", err)
		}
		timer := time.NewTimer(s.tick)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *ReputationScheduler) RunOnce(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()
	for {
		dids, err := s.store.ReputationSubjects(ctx, s.cursor, 100)
		if err != nil {
			return err
		}
		if len(dids) == 0 {
			s.cursor = ""
			if s.metrics != nil {
				s.metrics.LastSweep.SetToCurrentTime()
			}
			return nil
		}
		for _, did := range dids {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// The HTTP client's 10s timeout leaves time to persist a withdrawal.
			one, done := context.WithTimeout(ctx, 12*time.Second)
			err := s.manager.ReconcileReputation(one, did)
			done()
			s.cursor = did
			result := "ok"
			if err != nil {
				result = "error"
				slog.Warn("reputation reconciliation failed", "did_hash", loghash.ForLog(did), "err", err)
			}
			if s.metrics != nil {
				s.metrics.Reconciled.WithLabelValues(result).Inc()
			}
		}
	}
}
