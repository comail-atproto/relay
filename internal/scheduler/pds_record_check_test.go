// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// pdsRecordFixture is a stand-in for a member PDS's
// com.atproto.repo.getRecord endpoint. Responses are configured per
// "<did>|<rkey>" key; every request is counted so tests can assert the
// checker actually (or never) hit the PDS.
type pdsRecordFixture struct {
	// responses maps "<did>|<rkey>" to the canned reply.
	responses map[string]pdsRecordReply
	calls     atomic.Int64
}

type pdsRecordReply struct {
	status int
	body   string
}

func recordExists() pdsRecordReply {
	return pdsRecordReply{status: http.StatusOK, body: `{"uri":"at://x","value":{}}`}
}

func recordNotFound() pdsRecordReply {
	return pdsRecordReply{
		status: http.StatusBadRequest,
		body:   `{"error":"RecordNotFound","message":"Could not locate record"}`,
	}
}

func (f *pdsRecordFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" {
		http.Error(w, `{"error":"MethodNotImplemented"}`, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if got := q.Get("collection"); got != "email.atmos.attestation" {
		http.Error(w, fmt.Sprintf(`{"error":"InvalidRequest","message":"wrong collection %q"}`, got),
			http.StatusInternalServerError)
		return
	}
	key := q.Get("repo") + "|" + q.Get("rkey")
	reply, ok := f.responses[key]
	if !ok {
		http.Error(w, `{"error":"InvalidRequest","message":"not configured in fixture"}`,
			http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.status)
	w.Write([]byte(reply.body))
}

// plcPDSFixture serves PLC DID documents whose #atproto_pds service points
// at the given PDS URL. Per-DID HTTP status is configurable so tests can
// simulate PLC outages. Calls are counted.
type plcPDSFixture struct {
	pdsURL   string
	statuses map[string]int // did -> status; missing means 200
	calls    atomic.Int64
}

func (f *plcPDSFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	did := strings.TrimPrefix(r.URL.Path, "/")
	if status, ok := f.statuses[did]; ok && status != http.StatusOK {
		http.Error(w, "plc error", status)
		return
	}
	doc := map[string]any{
		"service": []map[string]string{
			{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": f.pdsURL},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(doc)
}

// newRecordCheckWorld wires the full fixture set: a TLS PDS server (the
// SSRF-guarded production client requires https PDS endpoints, so tests
// use httptest's TLS server plus its trusting client), and a plain-HTTP
// PLC server that resolves every DID to that PDS.
func newRecordCheckWorld(t *testing.T, records map[string]pdsRecordReply) (*plcPDSFixture, *pdsRecordFixture, *httptest.Server, *httptest.Server) {
	t.Helper()
	pdsFixture := &pdsRecordFixture{responses: records}
	pds := httptest.NewTLSServer(pdsFixture)
	t.Cleanup(pds.Close)

	plcFixture := &plcPDSFixture{pdsURL: pds.URL}
	plc := httptest.NewServer(plcFixture)
	t.Cleanup(plc.Close)

	return plcFixture, pdsFixture, plc, pds
}

// seedLabeledRKey is seedLabeled with an explicit rkey, which the PDS
// record checker needs to address the record on the member's PDS.
func seedLabeledRKey(t *testing.T, ctx context.Context, mgr *label.Manager, s *store.Store, did, domain, rkey string) int {
	t.Helper()
	att := &store.Attestation{
		DID:           did,
		RKey:          rkey,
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

func TestPDSRecordChecker_NegatesWhenRecordGone(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:recordgoneaaaaaaaaaaaaaa"
	if n := seedLabeledRKey(t, ctx, mgr, s, did, "gone.example.com", "rkey1"); n == 0 {
		t.Fatal("setup: expected at least 1 active label")
	}

	_, _, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": recordNotFound(),
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksGone != 1 {
		t.Errorf("ChecksGone = %d, want 1", stats.ChecksGone)
	}
	if stats.ChecksPresent != 0 {
		t.Errorf("ChecksPresent = %d, want 0", stats.ChecksPresent)
	}
	if stats.LastRunAt.IsZero() {
		t.Error("LastRunAt should be set after RunOnce")
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 after record removal", len(labels))
	}

	atts, err := s.GetAttestationsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 0 {
		t.Errorf("got %d attestation rows, want 0 — the stale row must be deleted", len(atts))
	}
}

func TestPDSRecordChecker_KeepsReplacementDuringLookup(t *testing.T) {
	ctx := t.Context()
	mgr, s := newTestManager(t)
	old := store.Attestation{
		DID: "did:plc:recordgoneaaaaaaaaaaaaaa", Domain: "example.com", RKey: "example.com",
		DKIMSelectors: []string{"oldr", "olde"},
	}
	if err := s.UpsertAttestation(ctx, &old); err != nil {
		t.Fatal(err)
	}
	replacement := old
	replacement.DKIMSelectors = []string{"newr", "newe"}
	pds := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.UpsertAttestation(r.Context(), &replacement); err != nil {
			t.Error(err)
			http.Error(w, "fixture failed", http.StatusInternalServerError)
			return
		}
		reply := recordNotFound()
		w.WriteHeader(reply.status)
		w.Write([]byte(reply.body))
	}))
	defer pds.Close()
	resolve := func(context.Context, string) (string, error) { return pds.URL, nil }
	checker := NewPDSRecordChecker(mgr, s, "", pds.Client(), resolve, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := checker.Stats().ChecksGone; got != 1 {
		t.Fatalf("ChecksGone = %d, want 1", got)
	}
	got, err := s.GetAttestation(ctx, old.DID, old.Domain)
	if err != nil || got == nil || !slices.Equal(got.DKIMSelectors, replacement.DKIMSelectors) || !got.NextCheckAt.IsZero() {
		t.Fatalf("replacement must survive and remain due: %+v, %v", got, err)
	}
}

// TestPDSRecordChecker_KeepsWhenRecordPresent guards against false
// positives: a record that still exists (HTTP 200) must leave both the
// attestation row and the labels untouched.
func TestPDSRecordChecker_KeepsWhenRecordPresent(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:recordhereaaaaaaaaaaaaaa"
	before := seedLabeledRKey(t, ctx, mgr, s, did, "present.example.com", "rkey1")
	if before == 0 {
		t.Fatal("setup: expected at least 1 active label")
	}

	_, _, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": recordExists(),
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksPresent != 1 {
		t.Errorf("ChecksPresent = %d, want 1", stats.ChecksPresent)
	}
	if stats.ChecksGone != 0 {
		t.Errorf("ChecksGone = %d, want 0", stats.ChecksGone)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != before {
		t.Errorf("got %d active labels, want %d (present record must not negate)", len(labels), before)
	}

	atts, err := s.GetAttestationsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 1 {
		t.Errorf("got %d attestation rows, want 1 preserved", len(atts))
	}
}

// TestPDSRecordChecker_MultiDomainKeepsLabelWhileOtherVerified covers the
// multi-domain member: one of two attestation records was revoked, the
// other is still live. The stale row is removed but the label stays
// because the surviving verified attestation supports it.
func TestPDSRecordChecker_MultiDomainKeepsLabelWhileOtherVerified(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:multidomainaaaaaaaaaaaaa"
	seedLabeledRKey(t, ctx, mgr, s, did, "alpha.example.com", "rkeyalpha")
	seedLabeledRKey(t, ctx, mgr, s, did, "beta.example.com", "rkeybeta")

	_, _, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkeyalpha": recordNotFound(),
		did + "|rkeybeta":  recordExists(),
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	atts, err := s.GetAttestationsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 1 || atts[0].Domain != "beta.example.com" {
		t.Fatalf("attestation rows = %+v, want only beta.example.com to survive", atts)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		t.Error("labels must stay active while another verified attestation supports them")
	}
}

// TestPDSRecordChecker_5xxIsErrorNotGone is the safety-critical case: a
// PDS having a bad day must NOT be misread as a revocation. Negating live
// members on a transient outage would be an operator-trust failure.
func TestPDSRecordChecker_5xxIsErrorNotGone(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:pdsdownaaaaaaaaaaaaaaaaa"
	before := seedLabeledRKey(t, ctx, mgr, s, did, "down.example.com", "rkey1")

	_, _, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": {status: http.StatusServiceUnavailable, body: `{"error":"InternalServerError"}`},
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce should not fail on per-record error: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksGone != 0 {
		t.Errorf("ChecksGone = %d, want 0 (5xx must NOT be misread as record-gone)", stats.ChecksGone)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != before {
		t.Errorf("got %d active labels after 5xx, want %d preserved", len(labels), before)
	}
	atts, err := s.GetAttestationsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 1 {
		t.Errorf("got %d attestation rows after 5xx, want 1 preserved", len(atts))
	}
}

// TestPDSRecordChecker_Other400IsErrorNotGone: only the authoritative
// RecordNotFound error code means "the member deleted the record". Any
// other 400 (malformed request, API drift, repo-level states) is an
// error — labels must NOT come down on guesses.
func TestPDSRecordChecker_Other400IsErrorNotGone(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:weird400aaaaaaaaaaaaaaaa"
	before := seedLabeledRKey(t, ctx, mgr, s, did, "weird.example.com", "rkey1")

	_, _, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": {status: http.StatusBadRequest, body: `{"error":"InvalidRequest","message":"nope"}`},
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksGone != 0 {
		t.Errorf("ChecksGone = %d, want 0 (non-RecordNotFound 400 must not negate)", stats.ChecksGone)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != before {
		t.Errorf("got %d active labels, want %d preserved", len(labels), before)
	}
}

// TestPDSRecordChecker_PLCFailureIsError: when the PDS endpoint cannot be
// resolved, the record's existence is unknown — count an error, touch
// nothing, and never reach the PDS.
func TestPDSRecordChecker_PLCFailureIsError(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:plcbrokenaaaaaaaaaaaaaaa"
	before := seedLabeledRKey(t, ctx, mgr, s, did, "noplc.example.com", "rkey1")

	plcFixture, pdsFixture, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": recordNotFound(), // would negate IF resolution worked — it must not
	})
	plcFixture.statuses = map[string]int{did: http.StatusInternalServerError}

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksGone != 0 {
		t.Errorf("ChecksGone = %d, want 0", stats.ChecksGone)
	}
	if got := pdsFixture.calls.Load(); got != 0 {
		t.Errorf("PDS was called %d times despite failed resolution, want 0", got)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != before {
		t.Errorf("got %d active labels, want %d preserved", len(labels), before)
	}
}

// TestPDSRecordChecker_SkipsDIDWeb mirrors the tombstone checker's scope:
// did:web identities are not on the PLC directory, so the checker skips
// them entirely instead of generating guaranteed-failing lookups.
func TestPDSRecordChecker_SkipsDIDWeb(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:web:selfhosted.example.com"
	seedLabeledRKey(t, ctx, mgr, s, did, "selfhosted.example.com", "rkey1")

	plcFixture, pdsFixture, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{
		did + "|rkey1": recordNotFound(),
	})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	if got := plcFixture.calls.Load(); got != 0 {
		t.Errorf("PLC was called %d times for did:web, want 0", got)
	}
	if got := pdsFixture.calls.Load(); got != 0 {
		t.Errorf("PDS was called %d times for did:web, want 0", got)
	}
	if stats := checker.Stats(); stats.ChecksSkipped != 1 {
		t.Errorf("ChecksSkipped = %d, want 1", stats.ChecksSkipped)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		t.Error("did:web labels must be untouched by the PDS record checker")
	}
}

// TestPDSRecordChecker_SkipsEmptyRKey: rows ingested before the rkey
// column existed have rkey=” and cannot be addressed on the PDS. They
// must be skipped — an rkey-less getRecord would 400 and, worse, a buggy
// classifier could misread that as gone.
func TestPDSRecordChecker_SkipsEmptyRKey(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:norkeyaaaaaaaaaaaaaaaaaa"
	seedLabeledRKey(t, ctx, mgr, s, did, "norkey.example.com", "")

	plcFixture, pdsFixture, plc, pds := newRecordCheckWorld(t, map[string]pdsRecordReply{})

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	if got := plcFixture.calls.Load(); got != 0 {
		t.Errorf("PLC was called %d times for empty-rkey row, want 0", got)
	}
	if got := pdsFixture.calls.Load(); got != 0 {
		t.Errorf("PDS was called %d times for empty-rkey row, want 0", got)
	}
	if stats := checker.Stats(); stats.ChecksSkipped != 1 {
		t.Errorf("ChecksSkipped = %d, want 1", stats.ChecksSkipped)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		t.Error("empty-rkey labels must be untouched")
	}
}

// TestPDSRecordChecker_RejectsNonHTTPSPDS: a DID document is attacker-
// controllable, so a non-https serviceEndpoint must be refused before any
// request is made (the SSRF-guarded dialer is the deep defense; this is
// the cheap scheme pre-flight, mirroring cmd/labeler's validatePDSURL).
func TestPDSRecordChecker_RejectsNonHTTPSPDS(t *testing.T) {
	ctx := context.Background()
	mgr, s := newTestManager(t)

	did := "did:plc:plaintextaaaaaaaaaaaaaaa"
	before := seedLabeledRKey(t, ctx, mgr, s, did, "plaintext.example.com", "rkey1")

	// PDS fixture over plain HTTP: resolution succeeds but the scheme
	// check must refuse to fetch.
	pdsFixture := &pdsRecordFixture{responses: map[string]pdsRecordReply{
		did + "|rkey1": recordNotFound(),
	}}
	pds := httptest.NewServer(pdsFixture)
	defer pds.Close()
	plcFixture := &plcPDSFixture{pdsURL: pds.URL}
	plc := httptest.NewServer(plcFixture)
	defer plc.Close()

	checker := NewPDSRecordChecker(mgr, s, plc.URL, pds.Client(), nil, time.Hour, time.Millisecond)
	if err := checker.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	stats := checker.Stats()
	if stats.ChecksErr != 1 {
		t.Errorf("ChecksErr = %d, want 1", stats.ChecksErr)
	}
	if stats.ChecksGone != 0 {
		t.Errorf("ChecksGone = %d, want 0", stats.ChecksGone)
	}
	if got := pdsFixture.calls.Load(); got != 0 {
		t.Errorf("plain-http PDS was called %d times, want 0", got)
	}

	labels, err := s.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != before {
		t.Errorf("got %d active labels, want %d preserved", len(labels), before)
	}
}
