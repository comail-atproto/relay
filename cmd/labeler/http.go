// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"

	"github.com/comail-atproto/comail-relay/internal/server"
	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	"github.com/comail-atproto/comail-relay/pkg/obs"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// newLabelerHandler assembles the routes and middleware used by the live listener.
func newLabelerHandler(srv *server.Server, registry *prometheus.Registry, bootstrap, reverify, revoke, unrevoke http.Handler) http.Handler {
	registry.MustRegister(srv.MetricsCollector())
	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.Handle("/admin/bootstrap", bootstrap)
	mux.Handle("/admin/reverify", reverify)
	mux.Handle("/admin/revoke", revoke)
	mux.Handle("/admin/revoke-domain", revoke)
	mux.Handle("/admin/unrevoke", unrevoke)
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/version", buildinfo.Handler("labeler"))
	return otelhttp.NewHandler(obs.RequestLog(mux), "labeler")
}
