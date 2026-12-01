// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"github.com/comail-atproto/comail-relay/internal/background"
	"github.com/prometheus/client_golang/prometheus"
)

// newLabelerWorkerRunner registers panic metrics before any worker can start.
// Recovered workers exit; they are not restarted.
func newLabelerWorkerRunner(reg prometheus.Registerer) func(string, func()) {
	crashes := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "labeler_goroutine_crashes_total",
		Help: "Recovered labeler background goroutine panics, by worker.",
	}, []string{"worker"})
	reg.MustRegister(crashes)
	// Pre-seed a fixed set so the first panic is visible to increase(), and
	// unexpected names cannot introduce unbounded or sensitive label values.
	counters := make(map[string]prometheus.Counter)
	for _, name := range []string{
		"labeler.signal", "labeler.http.serve", "labeler.reverify",
		"labeler.reputation", "labeler.plc_tombstone", "labeler.pds_recheck",
		"labeler.jetstream", "labeler.cursor_save", "unknown",
	} {
		counters[name] = crashes.WithLabelValues(name)
	}
	record := func(name string) {
		counter, ok := counters[name]
		if !ok {
			counter = counters["unknown"]
		}
		counter.Inc()
	}
	return func(name string, fn func()) {
		background.GoSafeWithRecorder(name, fn, record)
	}
}
