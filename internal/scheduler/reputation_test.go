// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/internal/trustsignal"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestReputationSweepExistingAccountLifecycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	did := "did:plc:aaaaaaaaaaaaaaaaarhe6zhf"
	if err := st.UpsertAttestation(ctx, &store.Attestation{DID: did, Domain: "example.com", RelayMember: true, Verified: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// A future DNS deadline must not delay reputation changes.
	if err := st.UpdateVerificationState(ctx, did, "example.com", store.VerificationState{Status: "verified", NextCheckAt: time.Now().Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	signal := &trustsignal.Signal{Version: 1, Tier: "green", Confidence: 1, EvaluatedAt: time.Now()}
	var mu sync.Mutex
	unavailable := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing authentication")
		}
		if unavailable {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(label.SenderReputation{DID: did, Total: 200, Sentinel: signal})
	}))
	defer srv.Close()
	// Nil DNS/domain verifiers prove this pass only uses persisted verification.
	signer := newSigner(t)
	mgr := label.NewManager(signer, st, nil, nil)
	if err := mgr.ReconcileLabels(ctx, did); err != nil {
		t.Fatal(err)
	}
	mgr.SetReputationQuerier(label.NewHTTPReputationClient(srv.URL, "test-token", srv.Client()))
	metrics := label.NewReputationMetrics(prometheus.NewRegistry())
	mgr.SetReputationMetrics(metrics)
	sweep := NewReputationScheduler(mgr, st, metrics)
	check := func(want bool) {
		t.Helper()
		if err := sweep.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		labels, err := st.GetActiveLabelsForDID(ctx, did)
		if err != nil {
			t.Fatal(err)
		}
		values := map[string]bool{}
		for _, l := range labels {
			values[l.Val] = true
		}
		if values["clean-sender"] != want {
			t.Fatalf("clean-sender=%v want %v", values["clean-sender"], want)
		}
		if !values["relay-member"] || !values["verified-mail-operator"] {
			t.Fatal("reputation changed sending authorization")
		}
	}
	check(true)
	seq, err := st.GetLabelsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	after, err := st.GetLabelsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(seq) != len(after) {
		t.Fatal("unchanged sweep issued duplicate labels")
	}
	mu.Lock()
	signal.Tier = "yellow"
	mu.Unlock()
	check(false)
	mu.Lock()
	signal.Tier = "orange"
	mu.Unlock()
	check(false)
	mu.Lock()
	signal.Tier = "red"
	mu.Unlock()
	check(false)
	mu.Lock()
	signal.Tier = "green"
	mu.Unlock()
	check(true)
	mu.Lock()
	signal.EvaluatedAt = time.Now().Add(-6 * time.Minute)
	mu.Unlock()
	check(false)
	mu.Lock()
	signal.EvaluatedAt = time.Now()
	mu.Unlock()
	check(true)
	mu.Lock()
	unavailable = true
	mu.Unlock()
	check(false)
	// Restart the manager/sweep after the outage. Reconciliation must recover
	// from stored state; the fresh limiter also models separate minute ticks.
	mgr = label.NewManager(signer, st, nil, nil)
	mgr.SetReputationQuerier(label.NewHTTPReputationClient(srv.URL, "test-token", srv.Client()))
	mgr.SetReputationMetrics(metrics)
	sweep = NewReputationScheduler(mgr, st, metrics)
	mu.Lock()
	unavailable = false
	mu.Unlock()
	check(true)
	mu.Lock()
	signal = nil
	mu.Unlock()
	check(false)
	if got := testutil.ToFloat64(metrics.Decisions.WithLabelValues("positive")); got < 4 {
		t.Fatalf("missing consumption metrics: %v", got)
	}
	if got := testutil.ToFloat64(metrics.LastSweep); got == 0 {
		t.Fatal("missing completed sweep receipt")
	}
}

func TestReputationSweepDoesNotRestoreTombstonedLabels(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	did := "did:plc:aaaaaaaaaaaaaaaaarhe6zhf"
	if err := st.UpsertAttestation(ctx, &store.Attestation{DID: did, Domain: "example.com", Verified: true, RelayMember: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mgr := label.NewManager(newSigner(t), st, nil, nil)
	if err := mgr.ReconcileLabels(ctx, did); err != nil {
		t.Fatal(err)
	}
	if err := mgr.NegateAllLabelsForDID(ctx, did, "plc_tombstone"); err != nil {
		t.Fatal(err)
	}
	if err := NewReputationScheduler(mgr, st, nil).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	labels, err := st.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Fatalf("sweep restored %d withdrawn labels", len(labels))
	}
}

type delayedReputation struct {
	slow    string
	entered chan struct{}
}

func (q *delayedReputation) SenderReputation(ctx context.Context, did string, _ time.Time) (*label.SenderReputation, error) {
	if q.entered != nil {
		select {
		case q.entered <- struct{}{}:
		default:
		}
	}
	if did == q.slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &label.SenderReputation{Total: 200, Sentinel: &trustsignal.Signal{Version: 1, Tier: "green", Confidence: 1, EvaluatedAt: time.Now()}}, nil
}

func TestReputationSweepResumesAfterSlowSubject(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := label.NewManager(newSigner(t), st, nil, nil)
	dids := []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}
	for i, did := range dids {
		if err := st.UpsertAttestation(ctx, &store.Attestation{DID: did, Domain: []string{"a.example", "b.example"}[i], Verified: true, RelayMember: true, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ReconcileLabels(ctx, did); err != nil {
			t.Fatal(err)
		}
	}
	mgr.SetReputationQuerier(&delayedReputation{slow: dids[0]})
	sweep := NewReputationScheduler(mgr, st, nil)
	sweep.budget = 100 * time.Millisecond
	if err := sweep.RunOnce(ctx); err == nil {
		t.Fatal("expected bounded pass timeout")
	}
	if sweep.cursor != dids[0] {
		t.Fatalf("cursor=%q", sweep.cursor)
	}
	if err := sweep.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	labels, err := st.GetActiveLabelsForDID(ctx, dids[1])
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range labels {
		found = found || l.Val == "clean-sender"
	}
	if !found {
		t.Fatal("slow subject starved later account")
	}
	if sweep.cursor != "" {
		t.Fatal("completed traversal did not reset")
	}
}

func TestReputationSweepRunsOnStartup(t *testing.T) {
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	did := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := st.UpsertAttestation(ctx, &store.Attestation{DID: did, Domain: "startup.example", Verified: true, RelayMember: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	mgr := label.NewManager(newSigner(t), st, nil, nil)
	if err := mgr.ReconcileLabels(ctx, did); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	mgr.SetReputationQuerier(&delayedReputation{entered: entered})
	sweep := NewReputationScheduler(mgr, st, nil)
	sweep.tick = time.Hour
	done := make(chan error, 1)
	go func() { done <- sweep.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("startup waited for periodic tick")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not stop")
	}
}
