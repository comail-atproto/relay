// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestRevokeBackoffSchedule pins the pure-function backoff table from
// the spec. Lock the schedule so any tweak is an explicit change with
// a failing test, not a silent regression.
func TestRevokeBackoffSchedule(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{1, 30 * time.Second},
		{2, 1 * time.Minute},
		{3, 2 * time.Minute},
		{4, 5 * time.Minute},
		{5, 15 * time.Minute},
		{6, 15 * time.Minute},  // capped
		{99, 15 * time.Minute}, // capped, no deadline
		// Defensive: zero / negative attempts collapse to the first
		// bucket so a buggy caller doesn't end up with a zero-delay
		// hot-spin loop.
		{0, 30 * time.Second},
		{-1, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := revokeBackoff(tc.attempts); got != tc.want {
			t.Errorf("revokeBackoff(%d) = %v, want %v", tc.attempts, got, tc.want)
		}
	}
}

// revokeWorkerTestEnv bundles a fresh in-memory store + an httptest
// labeler that records call counts and lets the test inject success /
// failure responses per DID.
type revokeWorkerTestEnv struct {
	t       *testing.T
	store   *relaystore.Store
	worker  *RevokeWorker
	calls   int64 // atomic — total POST count across DIDs
	server  *httptest.Server
	handler func(w http.ResponseWriter, r *http.Request)
}

func newRevokeWorkerTestEnv(t *testing.T) *revokeWorkerTestEnv {
	t.Helper()
	st, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	env := &revokeWorkerTestEnv{t: t, store: st}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&env.calls, 1)
		if env.handler != nil {
			env.handler(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(env.server.Close)

	lc := NewLabelChecker(env.server.URL, &http.Client{Timeout: 5 * time.Second})
	lc.SetAdminToken("test-token")
	env.worker = NewRevokeWorker(RevokeWorkerConfig{
		Store:          st,
		Client:         lc,
		Tick:           50 * time.Millisecond,
		Now:            time.Now,
		PerCallTimeout: 2 * time.Second,
	})
	return env
}

// TestRevokeWorkerSuccessDeletes drives one drain cycle against a
// labeler that 200s every request. The queue row must be gone after.
func TestRevokeWorkerSuccessDeletes(t *testing.T) {
	env := newRevokeWorkerTestEnv(t)
	ctx := context.Background()

	if err := env.store.EnqueueRevocation(ctx, "did:plc:abc", "admin_delete"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 1 || errCount != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0", processed, errCount)
	}
	if got := atomic.LoadInt64(&env.calls); got != 1 {
		t.Fatalf("labeler calls: want 1, got %d", got)
	}

	due, err := env.store.DueRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("queue not drained: %d rows remain", len(due))
	}
}

// TestRevokeWorkerFailureRetries: labeler returns 500. The row must
// stay, attempt_count must increment, next_attempt_at must move into
// the future per the backoff schedule.
func TestRevokeWorkerFailureRetries(t *testing.T) {
	env := newRevokeWorkerTestEnv(t)
	ctx := context.Background()
	env.handler = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}

	// Pin "now" so we can assert the scheduled next-attempt deterministically.
	pinned := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	env.worker.now = func() time.Time { return pinned }

	if err := env.store.EnqueueRevocation(ctx, "did:plc:abc", "admin_delete"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 1 || errCount != 1 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/1", processed, errCount)
	}

	// Row must still exist, scheduled into the future.
	due, err := env.store.DueRevocations(ctx, pinned)
	if err != nil {
		t.Fatalf("DueRevocations: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("row should not be due yet, got %d due", len(due))
	}

	// Query rows due at pinned + 30s — the first-attempt backoff window
	// has elapsed; the row should reappear.
	due, err = env.store.DueRevocations(ctx, pinned.Add(31*time.Second))
	if err != nil {
		t.Fatalf("DueRevocations future: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("want 1 row due after 30s backoff, got %d", len(due))
	}
	if due[0].AttemptCount != 1 {
		t.Errorf("attempt_count: want 1 got %d", due[0].AttemptCount)
	}
	if due[0].LastError == "" {
		t.Errorf("last_error: want non-empty after failure")
	}
}

// TestRevokeWorkerSkipsFutureRows: a row scheduled in the future must
// not be picked up. Guards the ORDER BY / WHERE clause from regression.
func TestRevokeWorkerSkipsFutureRows(t *testing.T) {
	env := newRevokeWorkerTestEnv(t)
	ctx := context.Background()
	pinned := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	env.worker.now = func() time.Time { return pinned }

	// Insert a row with an explicit future next_attempt_at.
	if err := env.store.EnqueueRevocation(ctx, "did:plc:future", "admin_delete"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := env.store.RecordRevocationFailure(ctx, "did:plc:future", 1, pinned.Add(time.Hour), "x"); err != nil {
		t.Fatalf("record failure: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 0 || errCount != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 0/0", processed, errCount)
	}
	if got := atomic.LoadInt64(&env.calls); got != 0 {
		t.Fatalf("labeler calls: want 0 (future row), got %d", got)
	}
}

// TestRevokeWorkerRefreshMetricsZero: empty queue must publish zero on
// both gauges so a previously-elevated reading clears.
func TestRevokeWorkerRefreshMetricsZero(t *testing.T) {
	env := newRevokeWorkerTestEnv(t)
	ctx := context.Background()

	gotDepth := -1.0
	gotAge := -1.0
	env.worker.SetMetrics(
		gaugeSetter(func(v float64) { gotDepth = v }),
		gaugeSetter(func(v float64) { gotAge = v }),
	)

	env.worker.refreshMetrics(ctx)

	if gotDepth != 0 {
		t.Errorf("depth gauge: want 0, got %v", gotDepth)
	}
	if gotAge != 0 {
		t.Errorf("age gauge: want 0, got %v", gotAge)
	}
}

// TestRevokeWorkerRefreshMetricsNonEmpty: depth and age are reported
// from the live table state.
func TestRevokeWorkerRefreshMetricsNonEmpty(t *testing.T) {
	env := newRevokeWorkerTestEnv(t)
	ctx := context.Background()

	if err := env.store.EnqueueRevocation(ctx, "did:plc:a", "r"); err != nil {
		t.Fatalf("enqueue a: %v", err)
	}
	if err := env.store.EnqueueRevocation(ctx, "did:plc:b", "r"); err != nil {
		t.Fatalf("enqueue b: %v", err)
	}

	gotDepth := -1.0
	gotAge := -1.0
	env.worker.SetMetrics(
		gaugeSetter(func(v float64) { gotDepth = v }),
		gaugeSetter(func(v float64) { gotAge = v }),
	)

	env.worker.refreshMetrics(ctx)
	if gotDepth != 2 {
		t.Errorf("depth gauge: want 2, got %v", gotDepth)
	}
	if gotAge < 0 {
		t.Errorf("age gauge: want >=0, got %v", gotAge)
	}
}

// gaugeSetter adapts a func(float64) to the GaugeSetter interface so
// tests can capture Set() calls without standing up Prometheus.
type gaugeSetter func(float64)

func (g gaugeSetter) Set(v float64) { g(v) }
