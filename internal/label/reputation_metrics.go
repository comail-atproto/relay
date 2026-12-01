// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import "github.com/prometheus/client_golang/prometheus"

// ReputationMetrics uses a fixed outcome vocabulary; no subject identities.
type ReputationMetrics struct {
	Decisions  *prometheus.CounterVec
	Reconciled *prometheus.CounterVec
	LastSweep  prometheus.Gauge
}

func NewReputationMetrics(reg prometheus.Registerer) *ReputationMetrics {
	m := &ReputationMetrics{
		Decisions:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "comail_sentinel_trust_consumed_total", Help: "Sentinel trust decisions consumed by the labeler."}, []string{"effect"}),
		Reconciled: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "comail_reputation_reconcile_total", Help: "Periodic reputation reconciliation attempts."}, []string{"result"}),
		LastSweep:  prometheus.NewGauge(prometheus.GaugeOpts{Name: "comail_reputation_last_sweep_timestamp_seconds", Help: "Last completed traversal of all known label subjects; per-subject errors are counted separately."}),
	}
	reg.MustRegister(m.Decisions, m.Reconciled, m.LastSweep)
	for _, effect := range []string{"unavailable", "invalid", "stale", "soft_negative", "hard_negative", "learning", "history", "positive", "error"} {
		m.Decisions.WithLabelValues(effect)
	}
	for _, result := range []string{"ok", "error"} {
		m.Reconciled.WithLabelValues(result)
	}
	return m
}

// SetReputationMetrics is called once before serving or reconciling.
func (m *Manager) SetReputationMetrics(metrics *ReputationMetrics) { m.reputationMetrics = metrics }
