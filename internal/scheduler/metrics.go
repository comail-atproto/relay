// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics reports attestation counts by status and time to verification.
type Metrics struct {
	// ByStatus is a gauge of attestation rows grouped by lifecycle status
	// ("pending" | "verified" | "failed"). Sampled fresh on every reconciler
	// tick so a stuck cohort is visible without scraping the DB by hand.
	ByStatus *prometheus.GaugeVec

	// TimeToVerified observes seconds since creation when a pending or failed
	// row becomes verified. Successful rechecks of verified rows are excluded;
	// recovery from a later failure can produce another observation.
	TimeToVerified prometheus.Histogram
}

// attestationStatuses is the closed set of lifecycle statuses. The gauge is
// seeded to zero for each so a status that drops to zero rows reports 0 rather
// than going stale at its last non-zero value (a disappearing series in
// Prometheus reads as "no data", which hides a recovered cohort).
var attestationStatuses = []string{"pending", "verified", "failed"}

// NewMetrics registers metrics with buckets from 10 seconds to six hours,
// covering quick verification and delays while a member repairs DNS.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		ByStatus: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "comail_attestations_by_status",
			Help: "Number of attestations grouped by verification lifecycle status.",
		}, []string{"status"}),
		TimeToVerified: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "comail_attestation_time_to_verified_seconds",
			Help:    "Seconds from an attestation's creation to its first verified transition.",
			Buckets: []float64{10, 30, 60, 120, 300, 600, 1800, 3600, 21600},
		}),
	}
	reg.MustRegister(m.ByStatus, m.TimeToVerified)
	// Seed every status to zero so the series exists from process start.
	for _, st := range attestationStatuses {
		m.ByStatus.WithLabelValues(st).Set(0)
	}
	return m
}

// observeByStatus replaces the gauge's per-status values from a fresh count.
// Statuses absent from counts are reset to zero so a recovered cohort doesn't
// linger at a stale value.
func (m *Metrics) observeByStatus(counts map[string]int) {
	if m == nil {
		return
	}
	seen := make(map[string]bool, len(counts))
	for st, n := range counts {
		m.ByStatus.WithLabelValues(st).Set(float64(n))
		seen[st] = true
	}
	for _, st := range attestationStatuses {
		if !seen[st] {
			m.ByStatus.WithLabelValues(st).Set(0)
		}
	}
}

// observeTimeToVerified records the onboarding latency in seconds. Negative or
// zero durations (clock skew, missing created_at) are dropped rather than
// polluting the histogram with bogus sub-second observations.
func (m *Metrics) observeTimeToVerified(seconds float64) {
	if m == nil || seconds <= 0 {
		return
	}
	m.TimeToVerified.Observe(seconds)
}
