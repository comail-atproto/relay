// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import "github.com/prometheus/client_golang/prometheus"

// Metrics holds Sentinel's Prometheus surface. It is constructed once at
// startup and shared with the engine; nil is valid because every engine call
// site checks before incrementing. The full surface is registered eagerly so
// dashboards see zero values rather than missing metric names.
type Metrics struct {
	// Population of profiles by current tier.
	ProfilesTotal *prometheus.GaugeVec // tier

	// Alert, enforcement, and override lifecycle metrics.
	AlertsTotal     *prometheus.CounterVec // tier, rule_name
	AlertsActive    *prometheus.GaugeVec   // tier
	Enforcements    *prometheus.CounterVec // action
	OverridesActive *prometheus.GaugeVec   // override_type

	// Tick observability. The histogram surfaces tick latency so
	// operators can spot when the loop is approaching its budget.
	TickDuration prometheus.Histogram
	TickTimeouts prometheus.Counter
	TickErrors   *prometheus.CounterVec // step — list, rotate

	// Per-hook latency. Counts both successful and failed calls so
	// the histograms reflect the real cost on the hot path.
	HookDuration *prometheus.HistogramVec // hook — submission, bounce, complaint, recipient_attempt

	// WindowsRotated counts the number of profile windows the tick
	// loop has rotated.
	WindowsRotated prometheus.Counter

	// AlertsDeduped counts (rule_name) suppressions where a candidate
	// fire matched an already-active alert inside the dedup window.
	AlertsDeduped *prometheus.CounterVec // rule_name

	// AlertsResolved counts alert rows transitioned to resolved at
	// rotation when their rule stopped firing.
	AlertsResolved *prometheus.CounterVec // rule_name

	// TierTransitions counts each tier change, labeled with prior +
	// new tier. Useful for tracking escalation/de-escalation cadence.
	TierTransitions *prometheus.CounterVec // from, to

	// RuleFires counts every rule fire (pre-dedup) — surfaces rules
	// that are too eager before alerts settle into the dedup table.
	RuleFires *prometheus.CounterVec // rule_name, tier

	// Durable alert-delivery metrics. Dashboards
	// watch WebhookDelivery{outcome="exhausted"} to alert operators
	// when the webhook target is consistently unreachable — the doc's
	// "Webhook delivery failure" risk surfaces here as a metric.

	// WebhookDelivery counts each attempt outcome:
	//   - ok        — 2xx response, row marked delivered
	//   - failed    — non-2xx or transport error, row stays pending
	//   - exhausted — non-2xx and attempts == MaxAttempts, row failed
	//   - error     — store-side list/update error (instrument-only)
	WebhookDelivery *prometheus.CounterVec // outcome

	// WebhookDuration is the per-attempt latency histogram. Surfaces
	// receiver-side slowness before it manifests as outright failure.
	WebhookDuration prometheus.Histogram

	// FalsePositives counts /admin/sentinel/{did}/unblock calls that
	// reverted a sentinel-originated suspension, labeled by the
	// triggering rule. Lets operators see which rules are over-eager
	// before tuning thresholds.
	FalsePositives *prometheus.CounterVec // rule_name
}

// NewMetrics constructs the Sentinel metric surface and registers it
// with the given registerer. Caller is the relay's prometheus.Registry.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		ProfilesTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_sentinel_profiles_total",
			Help: "Active Sentinel profile rows by tier.",
		}, []string{"tier"}),
		AlertsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_alerts_total",
			Help: "Sentinel alerts emitted, by tier and rule.",
		}, []string{"tier", "rule_name"}),
		AlertsActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_sentinel_alerts_active",
			Help: "Currently unresolved Sentinel alerts, by tier.",
		}, []string{"tier"}),
		Enforcements: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_enforcements_total",
			Help: "Sentinel autonomous enforcement actions, by action.",
		}, []string{"action"}),
		OverridesActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_sentinel_overrides_active",
			Help: "Currently-active operator overrides, by type.",
		}, []string{"override_type"}),
		TickDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "atmosphere_sentinel_tick_duration_seconds",
			Help:    "Wall-clock duration of one Sentinel tick.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30, 45},
		}),
		TickTimeouts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_tick_timeout_total",
			Help: "Sentinel ticks that hit the per-tick context deadline.",
		}),
		TickErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_tick_errors_total",
			Help: "Errors during a Sentinel tick, by step.",
		}, []string{"step"}),
		HookDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "atmosphere_sentinel_hook_duration_seconds",
			Help:    "Wall-clock duration of a Sentinel hook call from the relay hot path.",
			Buckets: []float64{0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5},
		}, []string{"hook"}),
		WindowsRotated: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_windows_rotated_total",
			Help: "Profile windows rotated to a new hour by the tick loop.",
		}),
		AlertsDeduped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_alerts_deduped_total",
			Help: "Candidate alert rows suppressed by the (member, rule, tier) dedup window.",
		}, []string{"rule_name"}),
		AlertsResolved: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_alerts_resolved_total",
			Help: "Active alert rows resolved at rotation when their rule stopped firing.",
		}, []string{"rule_name"}),
		TierTransitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_tier_transitions_total",
			Help: "Sentinel tier changes, by prior and new tier.",
		}, []string{"from", "to"}),
		RuleFires: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_rule_fires_total",
			Help: "Per-rule fires by tier, pre-dedup. Surfaces too-eager rules.",
		}, []string{"rule_name", "tier"}),
		WebhookDelivery: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_webhook_delivery_total",
			Help: "Sentinel alert webhook delivery attempts, by outcome (ok|failed|exhausted|error).",
		}, []string{"outcome"}),
		WebhookDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "atmosphere_sentinel_webhook_duration_seconds",
			Help:    "Wall-clock duration of one sentinel webhook POST attempt.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10},
		}),
		FalsePositives: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_sentinel_false_positives_total",
			Help: "Sentinel-originated suspensions reversed via /unblock, by triggering rule.",
		}, []string{"rule_name"}),
	}
	reg.MustRegister(
		m.ProfilesTotal,
		m.AlertsTotal,
		m.AlertsActive,
		m.Enforcements,
		m.OverridesActive,
		m.TickDuration,
		m.TickTimeouts,
		m.TickErrors,
		m.HookDuration,
		m.WindowsRotated,
		m.AlertsDeduped,
		m.AlertsResolved,
		m.TierTransitions,
		m.RuleFires,
		m.WebhookDelivery,
		m.WebhookDuration,
		m.FalsePositives,
	)
	// Seed labels so /metrics output shows zeros for the dashboards
	// even before the first event fires.
	m.ProfilesTotal.WithLabelValues("green")
	m.ProfilesTotal.WithLabelValues("yellow")
	m.ProfilesTotal.WithLabelValues("orange")
	m.ProfilesTotal.WithLabelValues("red")
	for _, h := range []string{"submission", "bounce", "complaint", "recipient_attempt"} {
		m.HookDuration.WithLabelValues(h)
	}
	for _, o := range []string{"ok", "failed", "exhausted", "error"} {
		m.WebhookDelivery.WithLabelValues(o)
	}
	return m
}
