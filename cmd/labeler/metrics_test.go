// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/comail-atproto/comail-relay/internal/scheduler"
	"github.com/comail-atproto/comail-relay/internal/server"
	"github.com/comail-atproto/comail-relay/internal/store"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func TestLabelerHandlerMetrics(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "labels.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertAttestation(context.Background(), &store.Attestation{DID: "did:plc:test", Domain: "example.com", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertLabel(context.Background(), &store.Label{Src: "did:key:zTest", URI: "did:plc:test", Val: "relay-member", Cts: time.Now().UTC().Format(time.RFC3339), Sig: []byte("testsig"), RawCBOR: []byte("testraw")}); err != nil {
		t.Fatal(err)
	}
	srv := server.New(st, "did:key:zTest")
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	scheduler.NewMetrics(registry)
	admin := http.NotFoundHandler()
	handler := newLabelerHandler(srv, registry, admin, admin, admin, admin)
	// The PLC checker is installed after the HTTP listener starts in main.
	srv.SetPLCTombstoneStatsProvider(func() server.PLCTombstoneStats {
		return server.PLCTombstoneStats{ChecksOK: 7, ChecksTombstoned: 2, ChecksErr: 1, LastRunAt: time.Unix(1700000000, 0)}
	})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("scrape = %d: %s", w.Code, w.Body.String())
	}
	parser := expfmt.NewTextParser(model.LegacyValidation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(w.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"atmosphere_labels_total", "atmosphere_attestations_total", "atmosphere_websocket_connections", "labeler_plc_status_checks_total", "labeler_plc_status_last_run_unix_seconds", "comail_attestations_by_status", "comail_attestation_time_to_verified_seconds", "go_goroutines", "process_start_time_seconds"} {
		if families[name] == nil {
			t.Errorf("production scrape missing %s", name)
		}
	}
	for name, want := range map[string]float64{"atmosphere_labels_total": 1, "atmosphere_attestations_total": 1, "atmosphere_websocket_connections": 0, "labeler_plc_status_last_run_unix_seconds": 1700000000} {
		if family := families[name]; family != nil && (len(family.Metric) != 1 || family.Metric[0].GetGauge().GetValue() != want) {
			t.Errorf("%s = %v, want %v", name, family.Metric, want)
		}
	}
	if family := families["labeler_plc_status_checks_total"]; family != nil {
		got := map[string]float64{}
		for _, metric := range family.Metric {
			got[metric.Label[0].GetValue()] = metric.GetCounter().GetValue()
		}
		if len(got) != 3 || got["ok"] != 7 || got["tombstoned"] != 2 || got["err"] != 1 {
			t.Errorf("PLC counters = %v", got)
		}
	}
	// A successful response must not hide the inability to read store counts.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("closed-store scrape = %d, want 500", w.Code)
	}
}

func TestLabelerRecoveredWorkerPanics(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "labels.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	registry := prometheus.NewRegistry()
	goSafe := newLabelerWorkerRunner(registry)
	admin := http.NotFoundHandler()
	handler := newLabelerHandler(server.New(st, "did:key:zTest"), registry, admin, admin, admin, admin)
	workers := []string{
		"labeler.signal", "labeler.http.serve", "labeler.reverify",
		"labeler.reputation", "labeler.plc_tombstone", "labeler.pds_recheck",
		"labeler.jetstream", "labeler.cursor_save", "unknown",
	}
	scrape := func(want float64) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("scrape = %d: %s", w.Code, w.Body.String())
		}
		parser := expfmt.NewTextParser(model.LegacyValidation)
		families, err := parser.TextToMetricFamilies(strings.NewReader(w.Body.String()))
		if err != nil {
			t.Fatal(err)
		}
		family := families["labeler_goroutine_crashes_total"]
		if family == nil {
			t.Fatal("production scrape missing labeler_goroutine_crashes_total")
		}
		got := map[string]float64{}
		for _, metric := range family.Metric {
			if len(metric.Label) != 1 || metric.Label[0].GetName() != "worker" || metric.Counter == nil {
				t.Fatalf("unexpected panic metric: %v", metric)
			}
			got[metric.Label[0].GetValue()] = metric.GetCounter().GetValue()
		}
		if len(got) != len(workers) {
			t.Fatalf("panic series = %v, want exactly %v", got, workers)
		}
		for _, worker := range workers {
			if value, ok := got[worker]; !ok || value != want {
				t.Errorf("worker %q = %v (present=%v), want %v", worker, value, ok, want)
			}
		}
	}
	// Healthy workers leave every pre-seeded series at zero.
	scrape(0)
	synctest.Test(t, func(t *testing.T) {
		for _, worker := range workers {
			goSafe(worker, func() {})
		}
		synctest.Wait()
	})
	scrape(0)
	// A recovered panic must leave the process and its metrics handler alive.
	synctest.Test(t, func(t *testing.T) {
		for _, worker := range workers {
			goSafe(worker, func() { panic("fixture") })
		}
		synctest.Wait()
	})
	scrape(1)
	// Repeat concurrently and fold distinct unexpected names (including the
	// background helper's unnamed fallback) into the one unknown series.
	synctest.Test(t, func(t *testing.T) {
		for range 3 {
			for _, worker := range workers[:len(workers)-1] {
				goSafe(worker, func() { panic("fixture") })
			}
		}
		for _, worker := range []string{"", "unexpected-one", "unexpected-two"} {
			goSafe(worker, func() { panic("fixture") })
		}
		synctest.Wait()
	})
	scrape(4)
}
