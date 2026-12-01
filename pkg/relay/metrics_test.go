// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMetricsRegistration(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	if m == nil {
		t.Fatal("NewMetrics returned nil")
	}

	// Verify all metrics are registered by collecting them
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	expected := map[string]bool{
		"atmosphere_relay_messages_accepted_total":      false,
		"atmosphere_relay_messages_rejected_total":      false,
		"atmosphere_relay_messages_sent_total":          false,
		"atmosphere_relay_delivery_attempts_total":      false,
		"atmosphere_relay_bounces_total":                false,
		"atmosphere_relay_provider_policy_blocks_total": false,
		"atmosphere_relay_delivery_queue_depth":         false,
		"atmosphere_relay_members_total":                false,
		// All-time gauges consumed by atmos-heartbeat / the iOS status app
		// by exact name (chainlink #1174/#1175) — a rename must fail here.
		"atmosphere_relay_lifetime_signups_total":       false,
		"atmosphere_relay_lifetime_messages_sent_total": false,
		"atmosphere_relay_labeler_reachable":            false,
		"atmosphere_relay_auth_attempts_total":          false,
		"atmosphere_relay_ratelimit_hits_total":         false,
		"atmosphere_relay_complaints_total":             false,
		"comail_inbound_webhook_queue_depth":            false,
		"comail_inbound_webhook_oldest_seconds":         false,
		"comail_inbound_webhook_delivered_total":        false,
		"comail_inbound_webhook_failed_total":           false,
		"comail_inbound_webhook_dead_letter_total":      false,
	}

	for _, f := range families {
		if _, ok := expected[*f.Name]; ok {
			expected[*f.Name] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("metric %q not registered", name)
		}
	}
}

func TestMetricsCounterIncrements(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	// Increment counters
	m.MessagesAccepted.Inc()
	m.MessagesAccepted.Inc()
	m.MessagesSent.Inc()
	m.MessagesRejected.WithLabelValues("rate_limit").Inc()
	m.MessagesRejected.WithLabelValues("auth_failed").Inc()
	m.MessagesRejected.WithLabelValues("rate_limit").Inc()
	m.DeliveryAttempts.WithLabelValues("sent").Inc()
	m.DeliveryAttempts.WithLabelValues("bounced").Inc()
	m.DeliveryAttempts.WithLabelValues("deferred").Inc()
	m.BouncesTotal.WithLabelValues("hard").Inc()
	m.BouncesTotal.WithLabelValues("soft").Inc()
	m.BouncesTotal.WithLabelValues("hard").Inc()
	m.ProviderBlocksTotal.WithLabelValues("microsoft", "s3150").Inc()
	m.AuthAttempts.WithLabelValues("success").Inc()
	m.AuthAttempts.WithLabelValues("failure").Inc()
	m.RateLimitHits.WithLabelValues("hourly").Inc()
	m.RateLimitHits.WithLabelValues("global").Inc()

	// Verify values
	if v := testutil.ToFloat64(m.MessagesAccepted); v != 2 {
		t.Errorf("MessagesAccepted = %v, want 2", v)
	}
	if v := testutil.ToFloat64(m.MessagesSent); v != 1 {
		t.Errorf("MessagesSent = %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.MessagesRejected.WithLabelValues("rate_limit")); v != 2 {
		t.Errorf("MessagesRejected(rate_limit) = %v, want 2", v)
	}
	if v := testutil.ToFloat64(m.BouncesTotal.WithLabelValues("hard")); v != 2 {
		t.Errorf("BouncesTotal(hard) = %v, want 2", v)
	}
	if v := testutil.ToFloat64(m.ProviderBlocksTotal.WithLabelValues("microsoft", "s3150")); v != 1 {
		t.Errorf("ProviderBlocksTotal(microsoft, s3150) = %v, want 1", v)
	}
}

func TestMetricsGauges(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	// Set gauges
	m.DeliveryQueueDepth.Set(42)
	m.MembersTotal.WithLabelValues("active").Set(5)
	m.MembersTotal.WithLabelValues("suspended").Set(1)
	m.LabelerReachable.Set(1)

	if v := testutil.ToFloat64(m.DeliveryQueueDepth); v != 42 {
		t.Errorf("DeliveryQueueDepth = %v, want 42", v)
	}
	if v := testutil.ToFloat64(m.MembersTotal.WithLabelValues("active")); v != 5 {
		t.Errorf("MembersTotal(active) = %v, want 5", v)
	}
	if v := testutil.ToFloat64(m.LabelerReachable); v != 1 {
		t.Errorf("LabelerReachable = %v, want 1", v)
	}
}

func TestMetricsComplaintsTotalPreInitialized(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	type combo struct{ ft, p string }
	want := map[combo]bool{
		{"abuse", "gmail"}:     false,
		{"abuse", "microsoft"}: false,
		{"abuse", "yahoo"}:     false,
		{"abuse", "other"}:     false,
		{"fraud", "gmail"}:     false,
		{"fraud", "other"}:     false,
		{"not-spam", "gmail"}:  false,
		{"other", "other"}:     false,
	}

	for _, f := range families {
		if f.GetName() != "atmosphere_relay_complaints_total" {
			continue
		}
		for _, m := range f.Metric {
			var ft, p string
			for _, l := range m.Label {
				switch l.GetName() {
				case "feedback_type":
					ft = l.GetValue()
				case "provider":
					p = l.GetValue()
				}
			}
			c := combo{ft, p}
			if _, ok := want[c]; ok {
				want[c] = true
			}
		}
	}

	for c, found := range want {
		if !found {
			t.Errorf("ComplaintsTotal{feedback_type=%q, provider=%q} not pre-initialized", c.ft, c.p)
		}
	}
}

func TestMetricsComplaintReceiredOspreyPreInitialized(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	for _, label := range []string{"complaint_received"} {
		for _, metricName := range []string{
			"atmosphere_relay_osprey_events_emitted_total",
			"atmosphere_relay_osprey_events_failed_total",
		} {
			found := false
			for _, f := range families {
				if f.GetName() != metricName {
					continue
				}
				for _, m := range f.Metric {
					for _, l := range m.Label {
						if l.GetName() == "event_type" && l.GetValue() == label {
							found = true
						}
					}
				}
			}
			if !found {
				t.Errorf("event_type=%q must be pre-initialized in %s", label, metricName)
			}
		}
	}
}

func TestMetricsComplaintsTotalIncrement(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.ComplaintsTotal.WithLabelValues("abuse", "gmail").Inc()
	m.ComplaintsTotal.WithLabelValues("abuse", "gmail").Inc()
	m.ComplaintsTotal.WithLabelValues("fraud", "microsoft").Inc()

	if v := testutil.ToFloat64(m.ComplaintsTotal.WithLabelValues("abuse", "gmail")); v != 2 {
		t.Errorf("ComplaintsTotal(abuse, gmail) = %v, want 2", v)
	}
	if v := testutil.ToFloat64(m.ComplaintsTotal.WithLabelValues("fraud", "microsoft")); v != 1 {
		t.Errorf("ComplaintsTotal(fraud, microsoft) = %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.ComplaintsTotal.WithLabelValues("abuse", "yahoo")); v != 0 {
		t.Errorf("ComplaintsTotal(abuse, yahoo) = %v, want 0", v)
	}
}

func TestMetricsSuppressedReasonPreInitialized(t *testing.T) {
	// reason="suppressed" is set from cmd/relay/main.go when an unsubscribed
	// recipient is dropped. It must appear in the counter family at zero on
	// cold start so Grafana panels that filter by reason don't return no-data.
	reg := prometheus.NewRegistry()
	NewMetrics(reg)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	found := false
	for _, f := range families {
		if f.GetName() != "atmosphere_relay_messages_rejected_total" {
			continue
		}
		for _, m := range f.Metric {
			for _, l := range m.Label {
				if l.GetName() == "reason" && l.GetValue() == "suppressed" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error(`reason="suppressed" must be pre-initialized in MessagesRejected so dashboards render it at zero`)
	}
}

func TestMetricsPrometheusOutput(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.MessagesAccepted.Inc()
	m.MessagesSent.Inc()
	m.BouncesTotal.WithLabelValues("hard").Inc()
	m.DeliveryQueueDepth.Set(10)

	// Verify prometheus text output contains our metrics
	expected := `
# HELP atmosphere_relay_messages_accepted_total Total messages accepted for delivery.
# TYPE atmosphere_relay_messages_accepted_total counter
atmosphere_relay_messages_accepted_total 1
`
	if err := testutil.CollectAndCompare(m.MessagesAccepted, strings.NewReader(expected)); err != nil {
		t.Errorf("MessagesAccepted output: %v", err)
	}
}
