package obs

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func sampledCtx() context.Context {
	tid, _ := trace.TraceIDFromHex("0123456789abcdef0123456789abcdef")
	sid, _ := trace.SpanIDFromHex("0123456789abcdef")
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled,
	})
	return trace.ContextWithSpanContext(context.Background(), sc)
}

func TestTraceContextHandlerStampsTraceID(t *testing.T) {
	var buf bytes.Buffer
	lg := slog.New(traceContextHandler{slog.NewJSONHandler(&buf, nil)})

	lg.LogAttrs(sampledCtx(), slog.LevelInfo, "with-span")
	if !strings.Contains(buf.String(), `"trace_id":"0123456789abcdef0123456789abcdef"`) {
		t.Errorf("expected trace_id stamped; got %s", buf.String())
	}

	buf.Reset()
	lg.LogAttrs(context.Background(), slog.LevelInfo, "no-span")
	if strings.Contains(buf.String(), "trace_id") {
		t.Errorf("must not stamp trace_id without a span; got %s", buf.String())
	}
}

func TestRequestLogTraceIDNoPII(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(traceContextHandler{slog.NewJSONHandler(&buf, nil)}))
	defer slog.SetDefault(old)

	h := RequestLog(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest("GET", "/u/alice.example.com?token=secret", nil).WithContext(sampledCtx())
	h.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	for _, want := range []string{`"trace_id":"0123456789abcdef0123456789abcdef"`, `"method":"GET"`, `"status":204`} {
		if !strings.Contains(out, want) {
			t.Errorf("access log missing %s; got %s", want, out)
		}
	}
	for _, leak := range []string{"alice.example.com", "token=secret", "/u/"} {
		if strings.Contains(out, leak) {
			t.Errorf("access log leaked PII %q; got %s", leak, out)
		}
	}
}

func TestRequestLogPreservesWriterCapabilities(t *testing.T) {
	check := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("logging removed http.Flusher")
		}
		if _, ok := w.(http.Hijacker); ok {
			t.Error("logging added unsupported http.Hijacker")
		}
	})
	RequestLog(check).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}
