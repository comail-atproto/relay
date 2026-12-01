// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	labelsDesc       = prometheus.NewDesc("atmosphere_labels_total", "Total number of labels in the store.", nil, nil)
	attestationsDesc = prometheus.NewDesc("atmosphere_attestations_total", "Total number of attestations in the store.", nil, nil)
	connectionsDesc  = prometheus.NewDesc("atmosphere_websocket_connections", "Current number of WebSocket connections.", nil, nil)
	plcChecksDesc    = prometheus.NewDesc("labeler_plc_status_checks_total", "PLC status checks per outcome.", []string{"result"}, nil)
	plcLastRunDesc   = prometheus.NewDesc("labeler_plc_status_last_run_unix_seconds", "Unix timestamp of last completed PLC tombstone-check pass.", nil, nil)
)

type serverCollector struct{ server *Server }

// MetricsCollector exposes the server's metrics for registration alongside the
// process and reconciler collectors in the labeler's production registry.
func (s *Server) MetricsCollector() prometheus.Collector { return &serverCollector{server: s} }

func (c *serverCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{labelsDesc, attestationsDesc, connectionsDesc, plcChecksDesc, plcLastRunDesc} {
		ch <- desc
	}
}

func (c *serverCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stats, err := c.server.store.Stats(ctx)
	if err != nil {
		// Fail the scrape instead of making unavailable store counts look like zero.
		ch <- prometheus.NewInvalidMetric(labelsDesc, err)
		return
	}
	ch <- prometheus.MustNewConstMetric(labelsDesc, prometheus.GaugeValue, float64(stats.Labels))
	ch <- prometheus.MustNewConstMetric(attestationsDesc, prometheus.GaugeValue, float64(stats.Attestations))
	ch <- prometheus.MustNewConstMetric(connectionsDesc, prometheus.GaugeValue, float64(c.server.wsConns.Load()))
	c.server.plcStatsMu.RLock()
	provider := c.server.plcTombstoneStats
	c.server.plcStatsMu.RUnlock()
	if provider == nil {
		return
	}
	plc := provider()
	ch <- prometheus.MustNewConstMetric(plcChecksDesc, prometheus.CounterValue, float64(plc.ChecksOK), "ok")
	ch <- prometheus.MustNewConstMetric(plcChecksDesc, prometheus.CounterValue, float64(plc.ChecksTombstoned), "tombstoned")
	ch <- prometheus.MustNewConstMetric(plcChecksDesc, prometheus.CounterValue, float64(plc.ChecksErr), "err")
	// Preserve the distinction between a disabled/never-run checker and a run at
	// the Unix epoch; only completed runs expose the freshness timestamp.
	if !plc.LastRunAt.IsZero() {
		ch <- prometheus.MustNewConstMetric(plcLastRunDesc, prometheus.GaugeValue, float64(plc.LastRunAt.Unix()))
	}
}
