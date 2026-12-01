package obs

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// SetupTracing wires OpenTelemetry tracing for a service.
//
// The W3C trace-context + baggage propagator is always installed, so trace
// context flows across the relay→labeler hop even before a backend exists.
//
// A real OTLP/HTTP exporter + batching tracer provider is installed ONLY
// when COMAIL_OTLP_ENDPOINT is set. When it is unset the global no-op
// provider is left in place, so otelhttp instrumentation costs nothing —
// this module is safe to deploy before the backend lands.
//
// Sampling is parent-based with a TraceID-ratio root sampler
// (COMAIL_TRACE_SAMPLE_RATIO, default 0.1) so high-volume SMTP/HTTP paths
// are not traced at full rate. Never put member PII (email, DID) in span
// names or attributes — use domain/message-id/hash.
//
// The returned shutdown func flushes buffered spans; call it at process
// exit. It is always non-nil and safe to call even in the no-op case.
func SetupTracing(ctx context.Context, service string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	endpoint := strings.TrimSpace(os.Getenv("COMAIL_OTLP_ENDPOINT"))
	if endpoint == "" {
		// No trace backend configured yet (#1458b). Leave the global
		// no-op tracer provider; spans become cheap no-ops.
		return func(context.Context) error { return nil }, nil
	}

	// A collector base URL uses the OTLP trace path; explicit paths remain unchanged.
	if collectorURL, err := url.Parse(endpoint); err == nil && collectorURL.Path == "" {
		collectorURL.Path = "/v1/traces"
		endpoint = collectorURL.String()
	}
	exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpoint))
	if err != nil {
		return nil, fmt.Errorf("otlp trace exporter: %w", err)
	}

	res, err := resource.New(ctx, resource.WithAttributes(
		attribute.String("service.name", service),
	))
	if err != nil {
		return nil, fmt.Errorf("otel resource: %w", err)
	}

	tp := sdktrace.NewTracerProvider(
		// Redactor first so URL-bearing attributes are scrubbed at span
		// start, before the batcher exports them.
		sdktrace.WithSpanProcessor(redactingProcessor{}),
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(traceSampleRatio()))),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

// REDACTED replaces sensitive span attribute values.
const REDACTED = "[redacted]"

// sensitiveSpanAttrs are span attribute keys whose values can carry member
// PII — request paths like /u/<handle> and query strings that may hold
// tokens or addresses. otelhttp records these by default; we overwrite
// them so they never reach the trace backend. Low-cardinality, non-PII
// dimensions (http.method, http.route, http.status_code, service.name)
// are kept, which is enough to answer "what is slow/erroring" without
// exposing who. Wholesale redaction is deliberate: there is no reliable
// generic way to tell a PII-bearing path from a safe one.
var sensitiveSpanAttrs = map[attribute.Key]bool{
	"url.path":    true,
	"url.query":   true,
	"url.full":    true,
	"http.target": true,
	"http.url":    true,
	// Client/peer IPs are member PII (otelhttp records them by default).
	// server.address is our own host, not member data → kept.
	"client.address":       true,
	"network.peer.address": true,
	"http.client_ip":       true,
}

// redactingProcessor scrubs sensitive URL attributes at span start. It
// implements sdktrace.SpanProcessor; only OnStart does work (the span is
// mutable there), the rest are no-ops.
type redactingProcessor struct{}

func (redactingProcessor) OnStart(_ context.Context, s sdktrace.ReadWriteSpan) {
	for _, kv := range s.Attributes() {
		if sensitiveSpanAttrs[kv.Key] {
			s.SetAttributes(kv.Key.String(REDACTED))
		}
	}
	// otelhttp names server spans "{METHOD} {path}"; the path can carry a
	// member handle (e.g. "GET /u/alice.example.com"). Keep the method,
	// drop the path, so span NAMES carry no PII either (the attribute scrub
	// above only covers attributes). Non-HTTP spans (DB/queue/outbound)
	// don't start with an HTTP method, so they're left untouched.
	if m := httpMethodPrefix(s.Name()); m != "" {
		s.SetName(m)
	}
}

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	"HEAD": true, "OPTIONS": true, "CONNECT": true, "TRACE": true,
}

// httpMethodPrefix returns the leading HTTP method of a "{METHOD} {path}"
// span name, or "" if the name is not an HTTP-server span name.
func httpMethodPrefix(name string) string {
	sp := strings.IndexByte(name, ' ')
	if sp <= 0 {
		return ""
	}
	if method := name[:sp]; httpMethods[method] {
		return method
	}
	return ""
}

func (redactingProcessor) OnEnd(sdktrace.ReadOnlySpan)      {}
func (redactingProcessor) Shutdown(context.Context) error   { return nil }
func (redactingProcessor) ForceFlush(context.Context) error { return nil }

// traceSampleRatio reads COMAIL_TRACE_SAMPLE_RATIO (0.0–1.0), defaulting to
// 0.1 for unset/invalid values.
func traceSampleRatio() float64 {
	if v := strings.TrimSpace(os.Getenv("COMAIL_TRACE_SAMPLE_RATIO")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 && f <= 1 {
			return f
		}
	}
	return 0.1
}
