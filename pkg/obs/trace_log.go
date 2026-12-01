package obs

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/felixge/httpsnoop"
	"go.opentelemetry.io/otel/trace"
)

// traceContextHandler decorates an slog.Handler to stamp trace_id/span_id on
// any record whose context carries a valid span (Gitea #1496). This is what
// links logs to traces: a log emitted inside a request (via slog.*Context
// with the otelhttp request context) gets the same trace_id Tempo recorded,
// so Grafana can pivot exactly between a span and its logs. Records without a
// span context (e.g. stdlib log.Printf via the bridge) are passed through
// unchanged.
type traceContextHandler struct{ slog.Handler }

func (h traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceContextHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceContextHandler) WithGroup(name string) slog.Handler {
	return traceContextHandler{h.Handler.WithGroup(name)}
}

// RequestLog wraps an http.Handler to emit exactly one PII-free structured
// access log per request, carrying trace_id (via the context-aware handler
// above) so every traced request has a correlatable log line. It records
// method, status and duration ONLY — never the path or query, which can hold
// member handles/tokens. Install it INSIDE otelhttp.NewHandler so the span
// is already in the request context:
//
//	otelhttp.NewHandler(obs.RequestLog(h), "relay.public")
func RequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Preserve optional writer interfaces, including Hijacker for WebSockets
		// and Flusher for streaming responses. Do not advertise unsupported ones.
		hijacked := false
		writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
			Hijack: func(next httpsnoop.HijackFunc) httpsnoop.HijackFunc {
				return func() (net.Conn, *bufio.ReadWriter, error) {
					conn, rw, err := next()
					hijacked = err == nil
					return conn, rw, err
				}
			},
		})
		metrics := httpsnoop.CaptureMetrics(next, writer, r)
		status := metrics.Code
		// The WebSocket upgrader writes its 101 response directly to the
		// hijacked connection, bypassing ResponseWriter.WriteHeader.
		if hijacked && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			status = http.StatusSwitchingProtocols
		}
		slog.LogAttrs(r.Context(), slog.LevelInfo, "http.request",
			slog.String("method", r.Method),
			slog.Int("status", status),
			slog.Int64("duration_ms", metrics.Duration.Milliseconds()),
		)
	})
}
