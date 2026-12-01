// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// brokenServer always returns 500 so the enforcer treats Osprey as
// unreachable. Used to drive the fail-closed branch.
func brokenServer(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(s.Close)
	return s
}

type stubColdRecorder struct {
	mu    sync.Mutex
	calls map[string]int
}

func newStubColdRecorder() *stubColdRecorder {
	return &stubColdRecorder{calls: map[string]int{}}
}
func (s *stubColdRecorder) IncColdCacheDecision(d string) {
	s.mu.Lock()
	s.calls[d]++
	s.mu.Unlock()
}
func (s *stubColdRecorder) count(d string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[d]
}

// TestEnforcer_ColdCacheFailClosedByDefault pins the central #215
// invariant: a cold cache + Osprey unreachable rejects with
// ErrOspreyColdCache by default, NOT silently allows.
func TestEnforcer_ColdCacheFailClosedByDefault(t *testing.T) {
	srv := brokenServer(t)
	e := NewOspreyEnforcer(srv.URL, &http.Client{Timeout: 200 * time.Millisecond})
	rec := newStubColdRecorder()
	e.SetColdCacheRecorder(rec)

	policy, err := e.GetPolicy(context.Background(), "did:plc:cold")
	if !errors.Is(err, ErrOspreyColdCache) {
		t.Fatalf("expected ErrOspreyColdCache, got err=%v", err)
	}
	if policy == nil {
		t.Errorf("policy should be non-nil even on error (defaultPolicy)")
	}
	if rec.count("denied") != 1 {
		t.Errorf("denied count = %d, want 1", rec.count("denied"))
	}
	if rec.count("allowed") != 0 {
		t.Errorf("allowed count = %d, want 0 (default is fail-closed)", rec.count("allowed"))
	}
}

// TestEnforcer_ColdCacheFailOpenOptIn confirms the legacy fail-open
// path can be restored via SetFailClosedOnColdCache(false).
func TestEnforcer_ColdCacheFailOpenOptIn(t *testing.T) {
	srv := brokenServer(t)
	e := NewOspreyEnforcer(srv.URL, &http.Client{Timeout: 200 * time.Millisecond})
	e.SetFailClosedOnColdCache(false)
	rec := newStubColdRecorder()
	e.SetColdCacheRecorder(rec)

	_, err := e.GetPolicy(context.Background(), "did:plc:cold")
	if err != nil {
		t.Fatalf("opt-in fail-open should not return err, got %v", err)
	}
	if rec.count("allowed") != 1 {
		t.Errorf("allowed count = %d, want 1", rec.count("allowed"))
	}
}

// TestEnforcer_SnapshotRoundTrip confirms persistence: write entries,
// snapshot, build a fresh enforcer pointed at the same path, load,
// and verify the entries replay AND the cold-cache branch does NOT
// fire (because the cache is no longer cold).
func TestEnforcer_SnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "cache.json")

	// Original enforcer: stuff a cache entry in.
	e1 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e1.SetSnapshotPath(snap)
	e1.cache["did:plc:warm"] = &ospreyEntry{
		activeLabels: map[string]struct{}{"highly_trusted": {}},
		fetchedAt:    time.Now(),
		complete:     true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	// Fresh enforcer + broken Osprey: would normally fail-closed
	// on cold cache. Loading the snapshot first means the cache is
	// warm for did:plc:warm, so the fail-closed branch never fires
	// for that DID.
	srv := brokenServer(t)
	e2 := NewOspreyEnforcer(srv.URL, &http.Client{Timeout: 200 * time.Millisecond})
	e2.SetSnapshotPath(snap)
	rec := newStubColdRecorder()
	e2.SetColdCacheRecorder(rec)
	n, err := e2.LoadSnapshot()
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	if n != 1 {
		t.Errorf("loaded entries = %d, want 1", n)
	}

	// Now policy lookup uses the cached entry — no broker call,
	// no cold-cache decision recorded.
	policy, err := e2.GetPolicy(context.Background(), "did:plc:warm")
	if err != nil {
		t.Errorf("warm-cache lookup returned err: %v", err)
	}
	if !policy.SkipWarming {
		t.Errorf("policy should reflect highly_trusted (SkipWarming=true): %+v", policy)
	}
	if rec.count("denied") != 0 || rec.count("allowed") != 0 {
		t.Errorf("cold-cache recorder fired for warm entry: denied=%d allowed=%d",
			rec.count("denied"), rec.count("allowed"))
	}

	// A DIFFERENT DID still cold-cache fails closed.
	if _, err := e2.GetPolicy(context.Background(), "did:plc:cold"); !errors.Is(err, ErrOspreyColdCache) {
		t.Errorf("unknown DID should fail-closed; err=%v", err)
	}
}

// TestEnforcer_LoadSnapshot_DropsExpired ensures stale entries don't
// outlive the 2*ttl freshness window. A snapshot from 1 month ago
// shouldn't keep serving labels indefinitely.
func TestEnforcer_LoadSnapshot_DropsExpired(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "cache.json")

	e1 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e1.SetSnapshotPath(snap)
	e1.cache["did:plc:fresh"] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now(),
		complete:     true,
	}
	e1.cache["did:plc:stale"] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now().Add(-30 * 24 * time.Hour),
		complete:     true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatal(err)
	}

	e2 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e2.SetSnapshotPath(snap)
	n, err := e2.LoadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("loaded entries = %d, want 1 (stale dropped)", n)
	}
	if _, ok := e2.cache["did:plc:fresh"]; !ok {
		t.Error("fresh entry missing from loaded cache")
	}
	if _, ok := e2.cache["did:plc:stale"]; ok {
		t.Error("stale entry survived load")
	}
}

// TestEnforcer_LoadSnapshot_MissingFileNoError covers first-boot:
// no snapshot exists yet, Load should be a clean no-op.
func TestEnforcer_LoadSnapshot_MissingFileNoError(t *testing.T) {
	e := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e.SetSnapshotPath(filepath.Join(t.TempDir(), "does-not-exist.json"))
	n, err := e.LoadSnapshot()
	if err != nil {
		t.Errorf("missing file should not error, got %v", err)
	}
	if n != 0 {
		t.Errorf("loaded = %d, want 0", n)
	}
}

func TestEnforcer_PolicyMutationRemovesPermissiveSnapshotEntry(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "cache.json")
	const did = "did:plc:mutatedaftersnapshot"

	e1 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e1.SetSnapshotPath(snap)
	e1.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now(),
		complete:     true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	_, _, accepted, err := e1.ApplyPolicyMutation(did, "auto_suspended", true, PolicyMutationPosition{
		ObservedAt: time.Now().Add(-time.Hour), HasKafkaOrder: true, KafkaOffset: 42,
	})
	if err != nil || !accepted {
		t.Fatalf("ApplyPolicyMutation: accepted=%v err=%v", accepted, err)
	}

	e2 := NewOspreyEnforcer("http://127.0.0.1:1", &http.Client{Timeout: 100 * time.Millisecond})
	e2.SetSnapshotPath(snap)
	loaded, err := e2.LoadSnapshot()
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	if loaded != 0 {
		t.Fatalf("loaded entries = %d, want mutated DID excluded until authoritative refresh", loaded)
	}
	if _, err := e2.GetPolicy(context.Background(), did); !errors.Is(err, ErrOspreyColdCache) {
		t.Fatalf("restart must fail closed instead of resurrecting permissive cache; err=%v", err)
	}
}

func TestEnforcer_DirtyMarkerRejectsPreMutationSnapshotAfterCrash(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "cache.json")

	e1 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e1.SetSnapshotPath(snap)
	e1.cache["did:plc:crashwindow"] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now(),
		complete:     true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if err := os.WriteFile(snap+".dirty", []byte("simulated crash\n"), 0o600); err != nil {
		t.Fatalf("write dirty marker: %v", err)
	}

	e2 := NewOspreyEnforcer("http://127.0.0.1:1", nil)
	e2.SetSnapshotPath(snap)
	loaded, err := e2.LoadSnapshot()
	if err == nil {
		t.Fatal("LoadSnapshot accepted a cache marked dirty by an interrupted mutation")
	}
	if loaded != 0 || len(e2.cache) != 0 {
		t.Fatalf("loaded=%d cache=%v, want empty fail-closed cache", loaded, e2.cache)
	}
}
