// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsSQLiteBusy(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("foreign key constraint failed"), false},
		{"locked plain", errors.New("database is locked"), true},
		{"locked uppercase", errors.New("Database Is Locked"), true},
		{"table locked", errors.New("database table is locked"), true},
		{"sqlite_busy", errors.New("SQLITE_BUSY: cannot start a transaction"), true},
		{"modernc paren-5 + busy", errors.New("database busy (5)"), true},
		{"modernc paren-5 + locked", errors.New("locked (5)"), true},
		{"paren-5 alone is NOT busy", errors.New("constraint code (5)"), false},
		{"wrapped", errors.New("insert message: database is locked"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSQLiteBusy(tc.err); got != tc.want {
				t.Errorf("IsSQLiteBusy(%q) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// stubBusyRecorder counts IncBusyError calls so tests can verify
// the store wiring without dragging Prometheus types into the test.
type stubBusyRecorder struct {
	mu    sync.Mutex
	calls map[string]int
}

func newStubBusyRecorder() *stubBusyRecorder {
	return &stubBusyRecorder{calls: map[string]int{}}
}

func (s *stubBusyRecorder) IncBusyError(op string) {
	s.mu.Lock()
	s.calls[op]++
	s.mu.Unlock()
}

func (s *stubBusyRecorder) count(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[op]
}

// TestSampleStats_ReturnsZeroOnFreshStore confirms the cheap-path
// invariant: SampleStats is safe to call before any traffic and
// returns sane zero-ish values rather than panicking on an
// uninitialized pool.
func TestSampleStats_ReturnsZeroOnFreshStore(t *testing.T) {
	s := testStore(t)
	ps := s.SampleStats()
	// OpenConnections may be 0 or 1 depending on whether testStore
	// pre-pinged. Just assert the shape didn't panic + returns
	// non-negative values.
	if ps.OpenConnections < 0 || ps.InUse < 0 || ps.Idle < 0 || ps.WaitCount < 0 {
		t.Fatalf("negative stats: %+v", ps)
	}
}

// TestSampleStats_TracksInUse drives a transaction that holds a
// connection and verifies SampleStats observes InUse > 0 while it
// runs. Verifies the gauge has any signal at all (not just hard-
// zero) when contention is occurring.
func TestSampleStats_TracksInUse(t *testing.T) {
	s := testStore(t)
	// Start a long query in a goroutine; hold it until the test
	// has had a chance to sample.
	release := make(chan struct{})
	started := make(chan struct{})
	var counted atomic.Int32
	go func() {
		// modernc/sqlite supports BEGIN IMMEDIATE; hold it.
		conn, err := s.db.Conn(context.Background())
		if err != nil {
			t.Errorf("get conn: %v", err)
			return
		}
		defer conn.Close()
		close(started)
		<-release
		counted.Store(1)
	}()
	<-started
	defer close(release)

	// Allow the sql.DB pool to register the open connection.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.SampleStats().InUse >= 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("SampleStats().InUse never reached >= 1; final: %+v", s.SampleStats())
}

// TestStore_BusyRecorder_OptionalNilSafe confirms callers can use
// the store without ever wiring a recorder. The recordIfBusy path
// must short-circuit on nil rather than panicking.
func TestStore_BusyRecorder_OptionalNilSafe(t *testing.T) {
	s := testStore(t)
	// No SetBusyRecorder call.
	out := s.recordIfBusy("any", errors.New("database is locked"))
	if out == nil || out.Error() != "database is locked" {
		t.Errorf("recordIfBusy nil-recorder returned %v, want pass-through", out)
	}
}

// TestStore_RecordIfBusy_WiresClassifier confirms recordIfBusy
// forwards busy errors and ignores non-busy errors.
func TestStore_RecordIfBusy_WiresClassifier(t *testing.T) {
	s := testStore(t)
	rec := newStubBusyRecorder()
	s.SetBusyRecorder(rec)

	// Busy: should count.
	s.recordIfBusy("op1", errors.New("database is locked"))
	if got := rec.count("op1"); got != 1 {
		t.Errorf("op1 count = %d, want 1", got)
	}

	// Non-busy: should NOT count.
	s.recordIfBusy("op2", errors.New("constraint failure"))
	if got := rec.count("op2"); got != 0 {
		t.Errorf("op2 count = %d, want 0 (non-busy err shouldn't increment)", got)
	}

	// Nil error: should NOT count.
	s.recordIfBusy("op3", nil)
	if got := rec.count("op3"); got != 0 {
		t.Errorf("op3 count = %d, want 0 (nil err shouldn't increment)", got)
	}
}
