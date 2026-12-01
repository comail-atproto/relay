// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
)

func TestMetricsConnectionAndPLCStates(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/xrpc/com.atproto.label.subscribeLabels", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	for _, tc := range []struct {
		name            string
		provider        func() PLCTombstoneStats
		checks, lastRun bool
	}{
		{name: "disabled"},
		{name: "not yet run", provider: func() PLCTombstoneStats { return PLCTombstoneStats{} }, checks: true},
		{name: "completed", provider: func() PLCTombstoneStats { return PLCTombstoneStats{LastRunAt: time.Unix(1700000000, 0)} }, checks: true, lastRun: true},
		{name: "disabled again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.SetPLCTombstoneStatsProvider(tc.provider)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, "atmosphere_websocket_connections 1\n") {
				t.Fatalf("connection metric missing: %d %s", w.Code, body)
			}
			if got := strings.Contains(body, "labeler_plc_status_checks_total{"); got != tc.checks {
				t.Errorf("PLC counters present = %v, want %v", got, tc.checks)
			}
			if got := strings.Contains(body, "\nlabeler_plc_status_last_run_unix_seconds "); got != tc.lastRun {
				t.Errorf("PLC last run present = %v, want %v", got, tc.lastRun)
			}
		})
	}
}

func TestMetricsProviderInstallationDuringScrapes(t *testing.T) {
	srv, _ := testServer(t)
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(srv.MetricsCollector())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			srv.SetPLCTombstoneStatsProvider(func() PLCTombstoneStats { return PLCTombstoneStats{ChecksOK: 1} })
			srv.SetPLCTombstoneStatsProvider(nil)
		}
	}()
	defer func() { <-done }()
	for range 100 {
		if _, err := registry.Gather(); err != nil {
			t.Fatal(err)
		}
	}
}
