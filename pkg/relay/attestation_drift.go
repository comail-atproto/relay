// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// AttestationDriftReconciler is the chainlink #431 detection job: a
// periodic background loop that sweeps every active member domain and
// flags any whose DID has no effective verified-mail-operator label at
// the labeler — the drifter.example / self.surf drift class, where a
// member lands status=active in member_domains with no labeler
// attestation row backing it.
//
// Detection ONLY. The reconciler never writes attestations or labels;
// remediation stays manual via the labeler's POST /admin/bootstrap.
// On drift it emits a log line per domain plus the
// atmos_relay_attestation_drift{domain=...} gauge so the operator can
// alert on the gap and backfill deliberately.
//
// Failure semantics are deliberately asymmetric:
//   - labeler reachable + label absent  → drift (alert)
//   - labeler unreachable / 5xx / bad body → skip the member, keep the
//     previous gauge verdict; "can't tell" must never read as
//     "attestation missing" or a labeler outage would page for every
//     active member at once.
type AttestationDriftReconciler struct {
	store    driftStore
	labels   DriftLabelQuerier
	metrics  driftMetrics
	interval time.Duration

	mu sync.Mutex
	// published tracks the domains that currently have an
	// atmos_relay_attestation_drift series, so a sweep can delete
	// stale series for domains that left the active roster without
	// clearing verdicts for members skipped on a labeler error.
	published map[string]struct{}
}

// Spec band for the sweep interval ("15min–daily, configurable").
// Zero / negative falls back to the default; out-of-band values are
// clamped rather than rejected so a typo'd config degrades gracefully.
const (
	DefaultAttestationDriftInterval = time.Hour
	MinAttestationDriftInterval     = 15 * time.Minute
	MaxAttestationDriftInterval     = 24 * time.Hour
)

// attestationRequiredLabel is the one label whose absence constitutes
// drift. relay-member alone is not enough — the attestation gap this
// job exists to catch is specifically the verified-mail-operator
// attestation row.
const attestationRequiredLabel = "verified-mail-operator"

// driftStore is the narrow store interface the reconciler reads.
// Production wires the real *relaystore.Store.
type driftStore interface {
	ListMembersWithDomains(ctx context.Context) ([]relaystore.MemberWithDomainSummary, error)
}

// DriftLabelQuerier is the strict labeler query the reconciler needs:
// effective (latest-record-wins, non-negated) labels with error
// propagation. *LabelChecker satisfies it via
// QueryEffectiveActiveLabels.
type DriftLabelQuerier interface {
	QueryEffectiveActiveLabels(ctx context.Context, did string) ([]string, error)
}

// driftMetrics is the narrow metrics surface used by the reconciler.
// *Metrics satisfies it via SetAttestationDrift / ClearAttestationDrift.
type driftMetrics interface {
	SetAttestationDrift(domain string, drifting bool)
	ClearAttestationDrift(domain string)
}

// noopDriftMetrics keeps the reconciler safe to run without a
// Prometheus registry (tests, bootstrap paths).
type noopDriftMetrics struct{}

func (noopDriftMetrics) SetAttestationDrift(string, bool) {}
func (noopDriftMetrics) ClearAttestationDrift(string)     {}

// AttestationDriftConfig configures the reconciler. Zero-value fields
// fall back to defaults: a 1h interval (clamped to the 15m–24h spec
// band) and no-op metrics.
type AttestationDriftConfig struct {
	Store    driftStore
	Labels   DriftLabelQuerier
	Metrics  driftMetrics
	Interval time.Duration
}

// NewAttestationDriftReconciler constructs a reconciler. Callers must
// call Start to begin the periodic loop, or drive SweepOnce directly.
func NewAttestationDriftReconciler(cfg AttestationDriftConfig) *AttestationDriftReconciler {
	interval := cfg.Interval
	switch {
	case interval <= 0:
		interval = DefaultAttestationDriftInterval
	case interval < MinAttestationDriftInterval:
		interval = MinAttestationDriftInterval
	case interval > MaxAttestationDriftInterval:
		interval = MaxAttestationDriftInterval
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = noopDriftMetrics{}
	}
	return &AttestationDriftReconciler{
		store:     cfg.Store,
		labels:    cfg.Labels,
		metrics:   metrics,
		interval:  interval,
		published: make(map[string]struct{}),
	}
}

// Interval returns the effective (defaulted + clamped) sweep cadence.
func (r *AttestationDriftReconciler) Interval() time.Duration {
	return r.interval
}

// AttestationDriftStats summarizes a single sweep for logs and tests.
type AttestationDriftStats struct {
	Checked        int // active member domains evaluated
	Drifted        int // domains flagged as drifting
	SkippedMembers int // active members skipped on a labeler error
}

// Start runs the periodic loop until ctx is done. Non-blocking; the
// loop runs in a GoSafe goroutine so a panic (poisoned store row,
// labeler client regression) is recovered, logged, and counted instead
// of crashing the relay. The first sweep fires immediately so a relay
// restart surfaces existing drift within seconds, not after an hour.
func (r *AttestationDriftReconciler) Start(ctx context.Context) {
	GoSafe("attestation_drift.loop", func() { r.loop(ctx) })
}

func (r *AttestationDriftReconciler) loop(ctx context.Context) {
	r.SweepOnce(ctx)

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.SweepOnce(ctx)
		}
	}
}

// SweepOnce runs a single drift sweep across all active member domains.
// Exported so tests (and a future admin endpoint) can drive the
// reconciler without the ticker. Per-member labeler errors are logged
// and skipped — one flaky DID must not halt the sweep — and a store
// error aborts the sweep without touching any published series.
func (r *AttestationDriftReconciler) SweepOnce(ctx context.Context) AttestationDriftStats {
	r.mu.Lock()
	defer r.mu.Unlock()

	var stats AttestationDriftStats

	members, err := r.store.ListMembersWithDomains(ctx)
	if err != nil {
		log.Printf("attestation_drift.list_members_error: %v", err)
		return stats
	}

	// Domains that should still have a series after this sweep:
	// every domain evaluated now, plus previously-published domains
	// of members we had to skip (their last verdict survives the
	// labeler outage instead of being cleared as stale).
	next := make(map[string]struct{})

	for _, m := range members {
		if m.Status != relaystore.StatusActive || len(m.Domains) == 0 {
			continue
		}

		labels, err := r.labels.QueryEffectiveActiveLabels(ctx, m.DID)
		if err != nil {
			stats.SkippedMembers++
			log.Printf("attestation_drift.labeler_error: did=%s domains=%d err=%v",
				m.DID, len(m.Domains), err)
			for _, d := range m.Domains {
				if _, ok := r.published[d]; ok {
					next[d] = struct{}{}
				}
			}
			continue
		}

		drifting := true
		for _, l := range labels {
			if l == attestationRequiredLabel {
				drifting = false
				break
			}
		}

		for _, d := range m.Domains {
			stats.Checked++
			if drifting {
				stats.Drifted++
				log.Printf("attestation_drift.detected: did=%s domain=%s missing_label=%s",
					m.DID, d, attestationRequiredLabel)
			}
			r.metrics.SetAttestationDrift(d, drifting)
			next[d] = struct{}{}
		}
	}

	for d := range r.published {
		if _, ok := next[d]; !ok {
			r.metrics.ClearAttestationDrift(d)
		}
	}
	r.published = next

	log.Printf("attestation_drift.sweep: checked=%d drifted=%d skipped_members=%d",
		stats.Checked, stats.Drifted, stats.SkippedMembers)
	return stats
}
