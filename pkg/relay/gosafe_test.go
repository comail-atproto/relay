// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakePanicRecorder captures IncGoroutineCrash calls so tests can
// assert the panic was both recovered and counted.
type fakePanicRecorder struct {
	mu    sync.Mutex
	calls map[string]int
}

func newFakePanicRecorder() *fakePanicRecorder {
	return &fakePanicRecorder{calls: map[string]int{}}
}

func (f *fakePanicRecorder) IncGoroutineCrash(name string) {
	f.mu.Lock()
	f.calls[name]++
	f.mu.Unlock()
}

func (f *fakePanicRecorder) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

// withRecorder swaps the package-global recorder for the duration of
// a test and restores the previous value on cleanup. Tests run in a
// single process so we serialize via a mutex to avoid races between
// parallel tests that might otherwise see each other's recorders.
var goSafeTestMu sync.Mutex

func withRecorder(t *testing.T, r PanicRecorder) {
	t.Helper()
	goSafeTestMu.Lock()
	prevHolder := goSafePanicRecorderPtr.Load()
	SetPanicRecorder(r)
	t.Cleanup(func() {
		goSafePanicRecorderPtr.Store(prevHolder)
		goSafeTestMu.Unlock()
	})
}

// awaitCount polls until f.count(name) reaches want or timeout.
// Failing fast on a missing increment is more useful than a
// timeout after the deferred recover ate the panic invisibly.
func awaitCount(t *testing.T, f *fakePanicRecorder, name string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.count(name) >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected %s count >= %d, got %d", name, want, f.count(name))
}

func TestGoSafe_RunsFnNoPanic(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)
	var ran atomic.Bool
	done := make(chan struct{})
	GoSafe("happy", func() {
		ran.Store(true)
		close(done)
	})
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("fn never ran")
	}
	if !ran.Load() {
		t.Fatal("ran flag not set")
	}
	if got := rec.count("happy"); got != 0 {
		t.Errorf("crash count = %d, want 0 on no-panic path", got)
	}
}

func TestGoSafe_RecoversPanicAndCounts(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)
	GoSafe("crashy", func() {
		panic("intentional test panic")
	})
	awaitCount(t, rec, "crashy", 1)
}

// TestGoSafe_ProcessSurvivesPanic — the load-bearing assertion of
// #209: a panicking goroutine must NOT terminate the process. Test
// runs the panicking GoSafe and then verifies a subsequent line of
// test code executes (which it cannot if the runtime crashed).
func TestGoSafe_ProcessSurvivesPanic(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)
	GoSafe("survivor", func() { panic("boom") })
	awaitCount(t, rec, "survivor", 1)
	// Reaching this line proves the runtime is still alive. If GoSafe
	// regresses to a no-recover, the panic propagates and the test
	// process dies before this assertion can run.
	if t.Failed() {
		t.Fatal("unreachable failure")
	}
}

func TestGoSafe_NilRecorderStillRecovers(t *testing.T) {
	withRecorder(t, nil) // explicit nil
	// Should not panic the test process.
	GoSafe("orphan", func() { panic("no recorder, no problem") })
	// Allow the goroutine time to schedule and recover.
	time.Sleep(50 * time.Millisecond)
}

func TestGoSafe_EmptyNameFallsBackToUnnamed(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)
	GoSafe("", func() { panic("anon") })
	awaitCount(t, rec, "unnamed", 1)
}

// TestGoSafe_MultiplePanicsCounted ensures the metric is per-name
// and accumulates correctly under load — covers the "poison record
// in a tight loop" scenario where the same goroutine panics
// repeatedly while a supervisor restarts it.
func TestGoSafe_MultiplePanicsCounted(t *testing.T) {
	rec := newFakePanicRecorder()
	withRecorder(t, rec)
	const n = 5
	for i := 0; i < n; i++ {
		GoSafe("burst", func() { panic("repeat") })
	}
	awaitCount(t, rec, "burst", n)
}
