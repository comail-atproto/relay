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

func TestUnrevokeBackoffSchedule(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{1, 30 * time.Second},
		{2, 1 * time.Minute},
		{3, 2 * time.Minute},
		{4, 5 * time.Minute},
		{5, 15 * time.Minute},
		{6, 15 * time.Minute},
		{99, 15 * time.Minute},
		{0, 30 * time.Second},
		{-1, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := unrevokeBackoff(tc.attempts); got != tc.want {
			t.Errorf("unrevokeBackoff(%d) = %v, want %v", tc.attempts, got, tc.want)
		}
	}
}

type unrevokeWorkerTestEnv struct {
	t       *testing.T
	store   *relaystore.Store
	worker  *UnrevokeWorker
	calls   int64
	server  *httptest.Server
	handler func(w http.ResponseWriter, r *http.Request)
}

func newUnrevokeWorkerTestEnv(t *testing.T) *unrevokeWorkerTestEnv {
	t.Helper()
	st, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	env := &unrevokeWorkerTestEnv{t: t, store: st}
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
	env.worker = NewUnrevokeWorker(UnrevokeWorkerConfig{
		Store:          st,
		Client:         lc,
		Tick:           50 * time.Millisecond,
		Now:            time.Now,
		PerCallTimeout: 2 * time.Second,
	})
	return env
}

func TestUnrevokeWorkerSuccessDeletes(t *testing.T) {
	env := newUnrevokeWorkerTestEnv(t)
	ctx := context.Background()

	if err := env.store.EnqueueUnrevocation(ctx, "did:plc:abc", "reenroll"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 1 || errCount != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/0", processed, errCount)
	}
	if got := atomic.LoadInt64(&env.calls); got != 1 {
		t.Fatalf("labeler calls: want 1, got %d", got)
	}

	due, err := env.store.DueUnrevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("DueUnrevocations: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("queue not drained: %d rows remain", len(due))
	}
}

func TestUnrevokeWorkerFailureRetries(t *testing.T) {
	env := newUnrevokeWorkerTestEnv(t)
	ctx := context.Background()
	env.handler = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}

	pinned := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	env.worker.now = func() time.Time { return pinned }

	if err := env.store.EnqueueUnrevocation(ctx, "did:plc:abc", "reenroll"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 1 || errCount != 1 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 1/1", processed, errCount)
	}

	due, err := env.store.DueUnrevocations(ctx, pinned)
	if err != nil {
		t.Fatalf("DueUnrevocations: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("row should not be due yet, got %d due", len(due))
	}

	due, err = env.store.DueUnrevocations(ctx, pinned.Add(31*time.Second))
	if err != nil {
		t.Fatalf("DueUnrevocations future: %v", err)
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

func TestUnrevokeWorkerSkipsFutureRows(t *testing.T) {
	env := newUnrevokeWorkerTestEnv(t)
	ctx := context.Background()
	pinned := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	env.worker.now = func() time.Time { return pinned }

	if err := env.store.EnqueueUnrevocation(ctx, "did:plc:future", "reenroll"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := env.store.RecordUnrevocationFailure(ctx, "did:plc:future", 1, pinned.Add(time.Hour), "x"); err != nil {
		t.Fatalf("record failure: %v", err)
	}

	if processed, errCount := env.worker.drainOnce(ctx); processed != 0 || errCount != 0 {
		t.Fatalf("drainOnce: processed=%d errs=%d want 0/0", processed, errCount)
	}
	if got := atomic.LoadInt64(&env.calls); got != 0 {
		t.Fatalf("labeler calls: want 0 (future row), got %d", got)
	}
}

func TestUnrevokeWorkerRefreshMetricsZero(t *testing.T) {
	env := newUnrevokeWorkerTestEnv(t)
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

func TestUnrevokeWorkerRefreshMetricsNonEmpty(t *testing.T) {
	env := newUnrevokeWorkerTestEnv(t)
	ctx := context.Background()

	if err := env.store.EnqueueUnrevocation(ctx, "did:plc:a", "r"); err != nil {
		t.Fatalf("enqueue a: %v", err)
	}
	if err := env.store.EnqueueUnrevocation(ctx, "did:plc:b", "r"); err != nil {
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
