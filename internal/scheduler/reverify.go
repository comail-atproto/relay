// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// defaultTick is the cadence for the indexed query of due attestations.
const defaultTick = 20 * time.Second

// Scheduler verifies due attestations and persists retry deadlines and attempt
// counts. Scheduling state survives restarts in the store.
type Scheduler struct {
	manager *label.Manager
	store   *store.Store

	// tick is the due-scan cadence (default defaultTick).
	tick time.Duration
	// driftCadence is the interval between checks of verified attestations.
	driftCadence time.Duration

	// nil metrics disables observations without disabling reconciliation.
	metrics *Metrics

	// now is injectable for tests; defaults to time.Now.
	now func() time.Time
}

// New uses interval for verified-attestation rechecks and defaultTick for
// scanning due rows.
func New(manager *label.Manager, store *store.Store, interval time.Duration) *Scheduler {
	return &Scheduler{
		manager:      manager,
		store:        store,
		tick:         defaultTick,
		driftCadence: interval,
		now:          time.Now,
	}
}

// SetMetrics configures observations; nil disables them.
func (s *Scheduler) SetMetrics(m *Metrics) {
	s.metrics = m
}

// Run blocks until cancellation, logging pass errors and returning ctx.Err().
func (s *Scheduler) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := s.RunOnce(ctx); err != nil {
				log.Printf("reconcile: %v", err)
			}
		}
	}
}

// RunOnce processes every attestation that is due at the current time: it
// re-evaluates each, increments/resets attempt_count, and writes the next
// backoff deadline. Per-row failures are logged and do not abort the pass.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	now := s.now().UTC()
	due, err := s.store.DueAttestations(ctx, now)
	if err != nil {
		return err
	}

	for i := range due {
		att := &due[i]
		if err := s.reconcileOne(ctx, att, now); err != nil && !errors.Is(err, store.ErrAttestationChanged) {
			log.Printf("reconcile %s/%s: %v", loghash.ForLog(att.DID), att.Domain, err)
		}
	}

	// Refresh the by-status gauge from the whole table (not just the due
	// subset) so the cohort counts reflect verified rows that weren't due
	// this tick. Best-effort: a count error is logged, not fatal — the
	// reconcile pass above already succeeded.
	if s.metrics != nil {
		counts, err := s.store.CountAttestationsByStatus(ctx)
		if err != nil {
			log.Printf("reconcile: count by status: %v", err)
		} else {
			s.metrics.observeByStatus(counts)
		}
	}
	return nil
}

// reconcileOne evaluates a single attestation and persists its verification and
// backoff state. ProcessAttestation has already written status/failure_kind/last_error
// and reconciled labels. This then computes the post-evaluation attempt_count and
// next_check_at and writes them with status, failure_kind, and last_error in one
// atomic state update.
func (s *Scheduler) reconcileOne(ctx context.Context, att *store.Attestation, now time.Time) error {
	outcome, reason, err := s.manager.ProcessAttestation(ctx, att)
	if err != nil {
		return err
	}

	// attempt_count: reset to 0 on success, otherwise increment from the value
	// observed before this evaluation.
	newAttempt := 0
	status := "verified"
	failureKind := ""
	lastError := ""
	if outcome != label.OutcomeVerified {
		newAttempt = att.AttemptCount + 1
		status = "failed"
		failureKind = outcome.FailureKind()
		lastError = reason
	}

	next := nextCheckAt(now, outcome, newAttempt, s.driftCadence)
	if err := s.store.UpdateVerificationState(ctx, att, store.VerificationState{
		Status:       status,
		FailureKind:  failureKind,
		LastError:    lastError,
		AttemptCount: newAttempt,
		NextCheckAt:  next,
	}); err != nil {
		return err
	}

	// Observe rows that become verified after pending or failed checks.
	if s.metrics != nil && outcome == label.OutcomeVerified &&
		att.Status != "verified" && !att.CreatedAt.IsZero() {
		s.metrics.observeTimeToVerified(now.Sub(att.CreatedAt).Seconds())
	}
	return nil
}
