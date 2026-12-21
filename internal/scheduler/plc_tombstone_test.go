// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// plcFixture is a minimal stand-in for plc.directory's GET /{did}
// endpoint. Per-DID responses are configured up-front; the handler
// records every request so tests can assert call counts.
type plcFixture struct {
	responses map[string]int // did -> http status to return
	calls     atomic.Int64
}

func newPLCFixture(responses map[string]int) *plcFixture {
	return &plcFixture{responses: responses}
}

func (f *plcFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	// Path is "/<did>" — strip the leading slash.
	did := strings.TrimPrefix(r.URL.Path, "/")
	status, ok := f.responses[did]
	if !ok {
		http.Error(w, "did not configured in fixture", http.StatusNotFound)
		return
	}
	w.WriteHeader(status)
	w.Write([]byte("{}\n"))
}

func newTestManager(t *testing.T) (*label.Manager, *store.Store) {
	t.Helper()
	s, err := store.New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	signer := newSigner(t)
	mgr := label.NewManager(signer, s, passDNS(), passDomain())
	return mgr, s
}

// seedLabeled inserts an attestation for did/domain and pushes it
// through ProcessAttestation so a real label exists. Returns the
// number of active labels created.
func seedLabeled(t *testing.T, ctx context.Context, mgr *label.Manager, s *store.Store, did, domain string) int {
	t.Helper()
	att := &store.Attestation{
		DID:           did,
		Domain:        domain,
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.ProcessAttestation(ctx, att); err != nil {
		t.Fatal(err)
	}
	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	return len(labels)
}

// TestTombstoneChecker_NegatesOn410 is the core happy-path: a labeled
// DID returns 410 Gone from the fixture (the PLC tombstone signal),
// and the checker negates all of its active labels.
func TestTombstoneChecker_NegatesOn410(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:tombstoneaaaaaaaaaaaaaaa"
	if n := seedLabeled(t, ctx, mgr, s, did, "tombstone.example.com"); n == 0 {
		t.Fatal("setup: expected at least 1 active label")
	}

	fixture := newPLCFixture(map[string]int{did: http.StatusGone})
	srv := httptest.NewServer(fixture)
	defer srv.Close()

	checker := NewTombstoneChecker(mgr, s, srv.URL, srv.Client(), time.Hour, 1*time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksTombstoned != 1 {
		t.Errorf("ChecksTombstoned = %d, want 1", stats.ChecksTombstoned)
	}
	if stats.ChecksOK != 0 {
		t.Errorf("ChecksOK = %d, want 0", stats.ChecksOK)
	}
	if stats.LastRunAt.IsZero() {
		t.Error("LastRunAt should be set after RunOnce")
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 after tombstone", len(labels))
	}
}

// TestTombstoneChecker_KeepsOn200 guards against false positives: a
// healthy DID (200) must NOT have its labels touched.
func TestTombstoneChecker_KeepsOn200(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:healthyaaaaaaaaaaaaaaaa3"
	beforeCount := seedLabeled(t, ctx, mgr, s, did, "healthy.example.com")
	if beforeCount == 0 {
		t.Fatal("setup: expected at least 1 active label")
	}

	fixture := newPLCFixture(map[string]int{did: http.StatusOK})
	srv := httptest.NewServer(fixture)
	defer srv.Close()

	checker := NewTombstoneChecker(mgr, s, srv.URL, srv.Client(), time.Hour, 1*time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksOK != 1 {
		t.Errorf("ChecksOK = %d, want 1", stats.ChecksOK)
	}
	if stats.ChecksTombstoned != 0 {
		t.Errorf("ChecksTombstoned = %d, want 0", stats.ChecksTombstoned)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != beforeCount {
		t.Errorf("got %d active labels, want %d (200 must not negate)", len(labels), beforeCount)
	}
}

// TestTombstoneChecker_SkipsDIDWeb proves did:web DIDs never hit PLC.
// PLC has no record of did:web identities, so polling them would just
// generate noise and burn rate-limit budget.
func TestTombstoneChecker_SkipsDIDWeb(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:web:webonly.example.com"
	seedLabeled(t, ctx, mgr, s, did, "webonly.example.com")

	// Fixture returns 410 for everything — but the checker should
	// never call it since the DID is did:web.
	fixture := newPLCFixture(map[string]int{did: http.StatusGone})
	srv := httptest.NewServer(fixture)
	defer srv.Close()

	checker := NewTombstoneChecker(mgr, s, srv.URL, srv.Client(), time.Hour, 1*time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	if got := fixture.calls.Load(); got != 0 {
		t.Errorf("PLC was called %d times for did:web, want 0", got)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		t.Error("did:web labels should be untouched by the tombstone checker")
	}
}

// TestTombstoneChecker_5xxIsErrorNotTombstone is the safety-critical
// case: PLC having a bad day (503, 504) must NOT be misread as a
// tombstone. Negating live members on a transient PLC outage would
// be a serious operator-trust failure.
func TestTombstoneChecker_5xxIsErrorNotTombstone(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:plcdownaaaaaaaaaaaaaaaaa"
	beforeCount := seedLabeled(t, ctx, mgr, s, did, "plcdown.example.com")

	// Always-503 fixture; checker should retry up to maxAttempts then
	// give up and count the result as an error, not a tombstone.
	fixture := &alwaysStatusFixture{status: http.StatusServiceUnavailable}
	srv := httptest.NewServer(fixture)
	defer srv.Close()

	checker := NewTombstoneChecker(mgr, s, srv.URL, srv.Client(), time.Hour, 1*time.Millisecond)
	// Shrink the retry budget so the test runs fast — we don't need
	// to verify the exponential ladder, just that the final outcome is
	// an error and labels stay live.
	checker.client = newFastRetryClient()

	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce should not fail on per-DID error: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksTombstoned != 0 {
		t.Errorf("ChecksTombstoned = %d, want 0 (5xx must NOT be misread as tombstone)", stats.ChecksTombstoned)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != beforeCount {
		t.Errorf("got %d active labels after 5xx, want %d preserved", len(labels), beforeCount)
	}
}

// TestTombstoneChecker_4xxIsErrorNotTombstone is the same guard for
// non-410 4xx codes. A 400/404 from PLC could mean "we changed the API"
// or "your DID was malformed" — either way, NOT a tombstone signal.
func TestTombstoneChecker_4xxIsErrorNotTombstone(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:misshapeaaaaaaaaaaaaaaaa"
	seedLabeled(t, ctx, mgr, s, did, "misshape.example.com")

	fixture := newPLCFixture(map[string]int{did: http.StatusBadRequest})
	srv := httptest.NewServer(fixture)
	defer srv.Close()

	checker := NewTombstoneChecker(mgr, s, srv.URL, srv.Client(), time.Hour, 1*time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksTombstoned != 0 {
		t.Errorf("ChecksTombstoned = %d, want 0 (400 must not negate)", stats.ChecksTombstoned)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		t.Error("400 must not cause labels to be negated")
	}
}

// alwaysStatusFixture serves a fixed status code regardless of path.
// Used to test the retry path without needing per-DID configuration.
type alwaysStatusFixture struct{ status int }

func (f *alwaysStatusFixture) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(f.status)
}

// newFastRetryClient returns an http.Client with a tiny timeout so the
// 5xx-retry test doesn't spend real seconds waiting on backoffs.
func newFastRetryClient() *http.Client {
	return &http.Client{Timeout: 500 * time.Millisecond}
}
