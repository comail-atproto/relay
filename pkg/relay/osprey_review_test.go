// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOspreyReviewRefreshesPolicyWithoutClearingOtherLabels(t *testing.T) {
	var cleared atomic.Bool
	const token = "01234567890123456789012345678901"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("missing operator credential")
			}
			cleared.Store(true)
			fmt.Fprint(w, `{"changed":true}`)
			return
		}
		if cleared.Load() {
			fmt.Fprint(w, `{"revision":"43","labels":{"domain_spray_suspended":{"status":1}}}`)
		} else {
			fmt.Fprint(w, `{"revision":"42","labels":{"auto_suspended":{"status":1},"domain_spray_suspended":{"status":1}}}`)
		}
	}))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	before, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || !before.Suspended {
		t.Fatalf("before = %+v, %v", before, err)
	}
	if _, err := e.ReviewLabel(t.Context(), "did:plc:test", "auto_suspended", "42", "operator", "confirmed false alert", token); err != nil {
		t.Fatal(err)
	}
	after, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || after.Suspended || !after.DomainSpraySuspended {
		t.Fatalf("after = %+v, %v", after, err)
	}
}

// A review POST can commit in label-api while its reply is lost. A concurrent
// send lookup may refill the cache with the pre-clear labels during the POST;
// the error path must still invalidate so the next lookup refetches.
func TestOspreyReviewLostReplyInvalidatesRefilledCache(t *testing.T) {
	var cleared atomic.Bool
	const token = "01234567890123456789012345678901"
	const did = "did:plc:lostreply"
	var e *OspreyEnforcer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// Concurrent SMTP lookup refills the cache with pre-clear labels.
			_, _ = e.GetPolicy(context.Background(), did)
			// The clear commits, then the reply is lost.
			cleared.Store(true)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server cannot hijack")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		if cleared.Load() {
			fmt.Fprint(w, `{"revision":"43","labels":{"domain_spray_suspended":{"status":1}}}`)
		} else {
			fmt.Fprint(w, `{"revision":"42","labels":{"auto_suspended":{"status":1}}}`)
		}
	}))
	defer srv.Close()
	e = NewOspreyEnforcer(srv.URL, srv.Client())
	before, err := e.GetPolicy(t.Context(), did)
	if err != nil || !before.Suspended {
		t.Fatalf("before = %+v, %v", before, err)
	}
	if _, err := e.ReviewLabel(t.Context(), did, "auto_suspended", "42", "operator", "confirmed false alert", token); err == nil {
		t.Fatal("lost reply should return an error")
	}
	after, err := e.GetPolicy(t.Context(), did)
	if err != nil || after.Suspended {
		t.Fatalf("cache refilled during lost reply still serves cleared label: %+v, %v", after, err)
	}
}

// A concurrent lookup can refill the pre-clear labels during the POST, and the
// periodic snapshot can run before the POST reply is handled. The in-flight
// review must fence that snapshot: the dirty marker stays, so a crash after the
// PostgreSQL commit cannot restore the cleared suspension on restart.
func TestOspreyReviewSnapshotFencedWhilePostInFlight(t *testing.T) {
	var cleared atomic.Bool
	const token = "01234567890123456789012345678901"
	const did = "did:plc:inflight"
	path := filepath.Join(t.TempDir(), "osprey.json")
	var e *OspreyEnforcer
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// A concurrent send lookup refills the pre-clear labels.
			e.mu.Lock()
			e.cache[did].fetchedAt = time.Now().Add(-2 * e.ttl)
			e.mu.Unlock()
			if _, err := e.GetPolicy(context.Background(), did); err != nil {
				t.Errorf("concurrent lookup: %v", err)
			}
			// PostgreSQL commits the clear, then the periodic snapshot runs
			// before the POST reply is processed (or the process crashes here).
			cleared.Store(true)
			if err := e.Snapshot(); err != nil {
				t.Errorf("snapshot during review: %v", err)
			}
			if _, err := os.Stat(path + ".dirty"); err != nil {
				t.Errorf("dirty marker cleared while review in flight: %v", err)
			}
			restored := NewOspreyEnforcer(srv.URL, srv.Client())
			restored.SetSnapshotPath(path)
			if _, err := restored.LoadSnapshot(); err == nil {
				t.Error("snapshot restored the pre-clear policy while the review was in flight")
			}
			fmt.Fprint(w, `{"changed":true}`)
			return
		}
		if cleared.Load() {
			fmt.Fprint(w, `{"revision":"43","labels":{}}`)
		} else {
			fmt.Fprint(w, `{"revision":"42","labels":{"auto_suspended":{"status":1}}}`)
		}
	}))
	defer srv.Close()
	e = NewOspreyEnforcer(srv.URL, srv.Client())
	e.SetSnapshotPath(path)
	before, err := e.GetPolicy(t.Context(), did)
	if err != nil || !before.Suspended {
		t.Fatalf("before = %+v, %v", before, err)
	}
	if _, err := e.ReviewLabel(t.Context(), did, "auto_suspended", "42", "operator", "confirmed false alert", token); err != nil {
		t.Fatal(err)
	}
	if err := e.Snapshot(); err != nil {
		t.Fatal(err)
	}
	restored := NewOspreyEnforcer(srv.URL, srv.Client())
	restored.SetSnapshotPath(path)
	if _, err := restored.LoadSnapshot(); err != nil {
		t.Fatalf("cleared policy did not load cleanly: %v", err)
	}
	policy, err := restored.GetPolicy(t.Context(), did)
	if err != nil || policy.Suspended {
		t.Fatalf("restored = %+v, %v", policy, err)
	}
}

// A definite non-mutating response (conflict, or a 503 saying reviews are not
// configured) proves label-api did not clear anything. The cached suspension
// must stay usable when Osprey then goes unreachable, or a fail-open relay
// would let a suspended sender send.
func TestOspreyReviewRejectionPreservesCachedPolicy(t *testing.T) {
	const token = "01234567890123456789012345678901"
	const did = "did:plc:rejected"
	for _, status := range []int{http.StatusConflict, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					if status == http.StatusServiceUnavailable {
						http.Error(w, "operator reviews are not configured", status)
					} else {
						http.Error(w, "rejected", status)
					}
					return
				}
				fmt.Fprint(w, `{"revision":"42","labels":{"auto_suspended":{"status":1}}}`)
			}))
			e := NewOspreyEnforcer(srv.URL, srv.Client())
			before, err := e.GetPolicy(t.Context(), did)
			if err != nil || !before.Suspended {
				srv.Close()
				t.Fatalf("before = %+v, %v", before, err)
			}
			_, err = e.ReviewLabel(t.Context(), did, "auto_suspended", "42", "operator", "confirmed false alert", token)
			if status == http.StatusConflict && !errors.Is(err, ErrOspreyReviewConflict) {
				srv.Close()
				t.Fatalf("conflict error = %v", err)
			}
			if status == http.StatusServiceUnavailable && err == nil {
				srv.Close()
				t.Fatal("unavailable review should return an error")
			}
			srv.Close()
			e.SetFailClosedOnColdCache(false)
			after, err := e.GetPolicy(t.Context(), did)
			if err != nil || !after.Suspended {
				t.Fatalf("definite rejection discarded cached suspension: %+v, %v", after, err)
			}
		})
	}
}

// A 503 "review could not be saved" is ambiguous: label-api may have committed
// the clear and then lost the PostgreSQL commit reply. Relay must invalidate
// the cached suspension (and not snapshot it) instead of treating every 503 as
// a definite rejection.
func TestOspreyReviewAmbiguous503InvalidatesCache(t *testing.T) {
	var cleared atomic.Bool
	const token = "01234567890123456789012345678901"
	const did = "did:plc:ambiguous503"
	path := filepath.Join(t.TempDir(), "osprey.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			cleared.Store(true)
			http.Error(w, "review could not be saved", http.StatusServiceUnavailable)
			return
		}
		if cleared.Load() {
			fmt.Fprint(w, `{"revision":"43","labels":{}}`)
		} else {
			fmt.Fprint(w, `{"revision":"42","labels":{"auto_suspended":{"status":1}}}`)
		}
	}))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.SetSnapshotPath(path)
	before, err := e.GetPolicy(t.Context(), did)
	if err != nil || !before.Suspended {
		t.Fatalf("before = %+v, %v", before, err)
	}
	if _, err := e.ReviewLabel(t.Context(), did, "auto_suspended", "42", "operator", "confirmed false alert", token); err == nil {
		t.Fatal("ambiguous 503 review should return an error")
	}
	if err := e.Snapshot(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "auto_suspended") {
		t.Fatalf("snapshot persisted cleared suspension after ambiguous 503: %s", data)
	}
	after, err := e.GetPolicy(t.Context(), did)
	if err != nil || after.Suspended {
		t.Fatalf("ambiguous 503 kept cached cleared suspension: %+v, %v", after, err)
	}
}

func TestOspreyReviewRequiresNativeCapability(t *testing.T) {
	for _, body := range []string{`{"revision":"42","labels":{}}`, `{"labels":{}}`, `{"reviewEnabled":false,"revision":"42","labels":{}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		e := NewOspreyEnforcer(srv.URL, srv.Client())
		snapshot, err := e.GetReviewSnapshot(t.Context(), "did:plc:test", true)
		srv.Close()
		if err != nil || snapshot.ReviewEnabled {
			t.Fatalf("old provider enabled unsafe review: %+v %v", snapshot, err)
		}
	}
}
