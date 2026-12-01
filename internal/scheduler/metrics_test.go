// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
)

// observeByStatus replaces the gauge from a fresh count, seeding zeros for
// absent statuses so a recovered cohort doesn't linger at a stale value.
func TestObserveByStatus_SeedsAndResets(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())

	// Initial seed: every status starts at 0.
	for _, st := range attestationStatuses {
		if got := testutil.ToFloat64(m.ByStatus.WithLabelValues(st)); got != 0 {
			t.Fatalf("seed: status %q = %v, want 0", st, got)
		}
	}

	m.observeByStatus(map[string]int{"pending": 3, "failed": 1})
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("pending")); got != 3 {
		t.Errorf("pending = %v, want 3", got)
	}
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("failed")); got != 1 {
		t.Errorf("failed = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("verified")); got != 0 {
		t.Errorf("verified = %v, want 0", got)
	}

	// A status that drops out of the count must reset to 0, not stay at 3.
	m.observeByStatus(map[string]int{"verified": 4})
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("pending")); got != 0 {
		t.Errorf("pending after reset = %v, want 0", got)
	}
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("verified")); got != 4 {
		t.Errorf("verified = %v, want 4", got)
	}
}

// observeTimeToVerified drops non-positive durations so clock skew / missing
// created_at never pollutes the histogram.
func TestObserveTimeToVerified_DropsNonPositive(t *testing.T) {
	m := NewMetrics(prometheus.NewRegistry())

	m.observeTimeToVerified(0)
	m.observeTimeToVerified(-5)
	if c := histogramSampleCount(t, m.TimeToVerified); c != 0 {
		t.Errorf("sample count = %d, want 0 after dropping non-positive", c)
	}

	m.observeTimeToVerified(42)
	if c := histogramSampleCount(t, m.TimeToVerified); c != 1 {
		t.Errorf("sample count = %d, want 1 after one valid observation", c)
	}
}

// Nil-receiver safety: an unwired Metrics must no-op rather than panic.
func TestMetrics_NilSafe(t *testing.T) {
	var m *Metrics
	m.observeByStatus(map[string]int{"pending": 1})
	m.observeTimeToVerified(10)
}

// A row's successful transition is observed; a successful drift recheck
// of that already verified row must not add another sample.
func TestReconcile_ObservesTimeToVerifiedOnTransition(t *testing.T) {
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ctx := context.Background()
	signer := newSigner(t)
	mgr := label.NewManager(signer, s, passDNS(), passDomain())

	created := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	att := &store.Attestation{
		DID:           "did:plc:tttttttttttttttttttttttt",
		Domain:        "tt.example",
		RKey:          "tt.example",
		DKIMSelectors: []string{"atmos20260527"},
		RelayMember:   true,
		Status:        "pending",
		CreatedAt:     created,
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}

	m := NewMetrics(prometheus.NewRegistry())
	sched := New(mgr, s, time.Hour)
	sched.SetMetrics(m)
	// 90s after creation: a clean verify.
	now := created.Add(90 * time.Second)
	sched.now = func() time.Time { return now }

	if err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if c := histogramSampleCount(t, m.TimeToVerified); c != 1 {
		t.Fatalf("after first verify: sample count = %d, want 1", c)
	}
	if sum := histogramSampleSum(t, m.TimeToVerified); sum != 90 {
		t.Errorf("observed sum = %v seconds, want 90", sum)
	}

	// The by-status gauge reflects the now-verified row.
	if got := testutil.ToFloat64(m.ByStatus.WithLabelValues("verified")); got != 1 {
		t.Errorf("verified gauge = %v, want 1", got)
	}

	// Make the verified row due again and re-run: a drift re-check must NOT
	// re-observe time-to-verified (still 1 sample).
	if err := s.UpdateVerificationState(ctx, att.DID, att.Domain, store.VerificationState{
		Status:      "verified",
		NextCheckAt: time.Time{}, // due now
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	sched.now = func() time.Time { return now }
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce (drift): %v", err)
	}
	if c := histogramSampleCount(t, m.TimeToVerified); c != 1 {
		t.Errorf("after drift re-check: sample count = %d, want 1 (no re-observe)", c)
	}
}

// histogramDTO writes a Histogram's current state into a protobuf DTO so the
// cumulative sample count and sum are inspectable (testutil exposes no direct
// accessor for a bare Histogram).
func histogramDTO(t *testing.T, h prometheus.Histogram) *dto.Histogram {
	t.Helper()
	var m dto.Metric
	if err := h.Write(&m); err != nil {
		t.Fatalf("histogram write: %v", err)
	}
	return m.GetHistogram()
}

func histogramSampleCount(t *testing.T, h prometheus.Histogram) uint64 {
	t.Helper()
	return histogramDTO(t, h).GetSampleCount()
}

func histogramSampleSum(t *testing.T, h prometheus.Histogram) float64 {
	t.Helper()
	return histogramDTO(t, h).GetSampleSum()
}
