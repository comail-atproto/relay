// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"

	"github.com/segmentio/kafka-go"
)

func TestEventSpool_WriteAndWalkRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewEventSpool(dir, 0)
	if err != nil {
		t.Fatalf("NewEventSpool: %v", err)
	}

	if err := s.Write("relay_attempt", "did:plc:a", []byte(`{"k":"v"}`)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := s.Write("delivery_result", "did:plc:b", []byte(`{"k":2}`)); err != nil {
		t.Fatalf("Write: %v", err)
	}

	if d := s.Depth(); d != 2 {
		t.Errorf("Depth = %d, want 2", d)
	}

	var seen []string
	r, fail, err := s.Walk(func(se SpooledEvent) error {
		seen = append(seen, se.EventType)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if r != 2 || fail != 0 {
		t.Errorf("replay count: replayed=%d failed=%d, want 2/0", r, fail)
	}
	if len(seen) != 2 || seen[0] != "relay_attempt" || seen[1] != "delivery_result" {
		t.Errorf("Walk order = %v, want [relay_attempt delivery_result]", seen)
	}
	if d := s.Depth(); d != 0 {
		t.Errorf("post-Walk depth = %d, want 0", d)
	}
}

func TestEventSpool_WalkLeavesFailedInPlace(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewEventSpool(dir, 0)
	_ = s.Write("a", "k", []byte(`{}`))
	_ = s.Write("b", "k", []byte(`{}`))

	// First pass: fail the first entry, succeed the rest.
	failOnce := true
	r, fail, _ := s.Walk(func(se SpooledEvent) error {
		if failOnce {
			failOnce = false
			return errors.New("simulated broker outage")
		}
		return nil
	})
	if r != 1 || fail != 1 {
		t.Errorf("first walk replayed=%d failed=%d, want 1/1", r, fail)
	}
	if d := s.Depth(); d != 1 {
		t.Errorf("depth after partial walk = %d, want 1 (failed entry retained)", d)
	}

	// Second pass: everything succeeds.
	r, fail, _ = s.Walk(func(se SpooledEvent) error { return nil })
	if r != 1 || fail != 0 {
		t.Errorf("second walk replayed=%d failed=%d, want 1/0", r, fail)
	}
	if d := s.Depth(); d != 0 {
		t.Errorf("post-recovery depth = %d, want 0", d)
	}
}

func TestEventSpool_DirCreatedWith0700(t *testing.T) {
	if !fsprivacy.ModeBitsObservable {
		t.Skip("POSIX permission bits are synthesised on this platform; nothing to observe (see internal/fsprivacy)")
	}
	dir := filepath.Join(t.TempDir(), "spool")
	s, err := NewEventSpool(dir, 0)
	if err != nil {
		t.Fatalf("NewEventSpool: %v", err)
	}
	_ = s

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat spool dir: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("spool dir mode = %o, want 0700", mode)
	}
}

func TestEventSpool_ExistingDirTightenedTo0700(t *testing.T) {
	if !fsprivacy.ModeBitsObservable {
		t.Skip("POSIX permission bits are synthesised on this platform; nothing to observe (see internal/fsprivacy)")
	}
	dir := filepath.Join(t.TempDir(), "spool")
	// Create the directory with overly-permissive 0755 to simulate
	// a spool dir left by an older version.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	s, err := NewEventSpool(dir, 0)
	if err != nil {
		t.Fatalf("NewEventSpool: %v", err)
	}
	_ = s

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat spool dir: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("existing spool dir mode = %o, want 0700 (tightened on construction)", mode)
	}
}

func TestEventSpool_FilesAre0600(t *testing.T) {
	if !fsprivacy.ModeBitsObservable {
		t.Skip("POSIX permission bits are synthesised on this platform; nothing to observe (see internal/fsprivacy)")
	}
	dir := t.TempDir()
	s, err := NewEventSpool(dir, 0)
	if err != nil {
		t.Fatalf("NewEventSpool: %v", err)
	}
	if err := s.Write("t", "k", []byte(`{}`)); err != nil {
		t.Fatalf("Write: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("file %s mode = %o, want 0600", e.Name(), mode)
		}
	}
}

type countingDropper struct {
	mu    sync.Mutex
	calls map[string]int
}

func (c *countingDropper) IncDropped(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls == nil {
		c.calls = map[string]int{}
	}
	c.calls[reason]++
}
func (c *countingDropper) count(r string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[r]
}

func TestEventSpool_OverflowDropsOldest(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewEventSpool(dir, 3) // tiny cap to make overflow easy
	d := &countingDropper{}
	s.SetDropper(d)

	for i := 0; i < 5; i++ {
		if err := s.Write("t", "k", []byte(`{}`)); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if got := s.Depth(); got != 3 {
		t.Errorf("Depth = %d, want 3 (cap)", got)
	}
	if d.count("overflow") != 2 {
		t.Errorf("overflow count = %d, want 2", d.count("overflow"))
	}
}

func TestEventSpool_CorruptEntryDroppedNotBlocking(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewEventSpool(dir, 0)
	if err := s.Write("good", "k", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	// Inject a corrupt file that bypasses Write — simulate a partial
	// pre-fsync write that survived a crash.
	corrupt := filepath.Join(dir, "0-deadbeef.json")
	if err := os.WriteFile(corrupt, []byte("not-json{"), 0o600); err != nil {
		t.Fatal(err)
	}

	r, fail, err := s.Walk(func(se SpooledEvent) error { return nil })
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	// Corrupt entry counts as failed AND is removed; good entry replays.
	if r != 1 {
		t.Errorf("replayed = %d, want 1", r)
	}
	if fail != 1 {
		t.Errorf("failed = %d, want 1 (corrupt)", fail)
	}
	// Corrupt file must be gone — otherwise it blocks the queue forever.
	if _, err := os.Stat(corrupt); !os.IsNotExist(err) {
		t.Errorf("corrupt file survived: stat err=%v", err)
	}
}

// stubWriter is a messageWriter that captures messages and lets tests
// flip between success and failure modes.
type stubWriter struct {
	mu      sync.Mutex
	written []kafka.Message
	failNow bool
}

func (w *stubWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failNow {
		return errors.New("broker unreachable")
	}
	w.written = append(w.written, msgs...)
	return nil
}
func (w *stubWriter) Close() error { return nil }
func (w *stubWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.written)
}

// TestEmitter_FailedSyncWriteSpoolsAndReplays exercises the
// integration between Emit's sync-error branch and ReplaySpool.
func TestEmitter_FailedSyncWriteSpoolsAndReplays(t *testing.T) {
	dir := t.TempDir()
	spool, _ := NewEventSpool(dir, 0)

	w := &stubWriter{failNow: true}
	e := newEmitterWithWriter(w)
	m := &fakeMetrics{}
	e.SetMetrics(m)
	e.SetSpool(spool)

	// First emit: writer fails, event lands on disk.
	e.Emit(context.Background(), EventData{EventType: "relay_attempt", SenderDID: "did:plc:test"})
	if got := spool.Depth(); got != 1 {
		t.Fatalf("post-failure spool depth = %d, want 1", got)
	}
	if got := m.spooled["relay_attempt"]; got != 1 {
		t.Errorf("spooled[relay_attempt] = %d, want 1", got)
	}

	// Recover the broker, replay.
	w.mu.Lock()
	w.failNow = false
	w.mu.Unlock()
	r, fail, err := e.ReplaySpool(context.Background())
	if err != nil {
		t.Fatalf("ReplaySpool: %v", err)
	}
	if r != 1 || fail != 0 {
		t.Errorf("replay r=%d fail=%d, want 1/0", r, fail)
	}
	if got := spool.Depth(); got != 0 {
		t.Errorf("post-replay spool depth = %d, want 0", got)
	}
	if got := m.replayed["relay_attempt"]; got != 1 {
		t.Errorf("replayed[relay_attempt] = %d, want 1", got)
	}
	if got := w.count(); got != 1 {
		t.Errorf("writer received %d messages, want 1", got)
	}
}

// TestEmitter_NoSpoolFallsBackToLegacy confirms backward-compat: an
// emitter with no spool wired drops failed events the same way as
// before #214 (logged + IncFailed only).
func TestEmitter_NoSpoolFallsBackToLegacy(t *testing.T) {
	w := &stubWriter{failNow: true}
	e := newEmitterWithWriter(w)
	m := &fakeMetrics{}
	e.SetMetrics(m)
	// SetSpool intentionally NOT called.

	e.Emit(context.Background(), EventData{EventType: "x", SenderDID: "k"})
	if m.failed["x"] != 1 {
		t.Errorf("failed[x] = %d, want 1", m.failed["x"])
	}
	if m.spooled["x"] != 0 {
		t.Errorf("spooled[x] = %d, want 0 (no spool wired)", m.spooled["x"])
	}
}
