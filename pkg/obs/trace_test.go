package obs

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestTraceExporterDiagnosticsDoNotLeakCollectorConfig(t *testing.T) {
	exporter, err := otlptracehttp.New(context.Background(),
		otlptracehttp.WithEndpointURL("http://collector.internal:4318"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := exporter.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown exporter: %v", err)
		}
	})
	var diagnostic string
	logger := funcr.NewJSON(func(message string) { diagnostic = message }, funcr.Options{})
	logger.Info("trace exporter", "exporter", exporter)
	if !strings.Contains(diagnostic, "otlptrace") {
		t.Fatalf("expected exporter diagnostic, got %q", diagnostic)
	}
	for _, sensitive := range []string{"collector.internal", "Endpoint", "Insecure"} {
		if strings.Contains(diagnostic, sensitive) {
			t.Errorf("exporter diagnostic exposes %q: %s", sensitive, diagnostic)
		}
	}
}

func TestRedactingProcessorSpanName(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(redactingProcessor{}),
		sdktrace.WithSpanProcessor(rec),
	)
	// input span name -> expected name after sanitization
	cases := map[string]string{
		"GET /u/alice.example.com":    "GET",              // member path stripped
		"POST /account?email=a@b.com": "POST",             // query stripped
		"GET /healthz":                "GET",              // even non-PII paths drop
		"relay.public":                "relay.public",     // no method -> untouched
		"db.query members":            "db.query members", // non-HTTP span untouched
	}
	for name := range cases {
		_, span := tp.Tracer("test").Start(context.Background(), name)
		span.End()
	}
	got := map[string]bool{}
	for _, s := range rec.Ended() {
		got[s.Name()] = true
	}
	for _, want := range cases {
		if !got[want] {
			t.Errorf("expected a span named %q after sanitization; got names %v", want, keys(got))
		}
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRedactingProcessor(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(redactingProcessor{}),
		sdktrace.WithSpanProcessor(rec),
	)
	_, span := tp.Tracer("test").Start(context.Background(), "relay.public",
		trace.WithAttributes(
			attribute.String("url.path", "/u/alice.example.com"),
			attribute.String("url.query", "token=secret"),
			attribute.String("http.target", "/u/alice.example.com?token=secret"),
			attribute.String("client.address", "203.0.113.7"),
			attribute.String("network.peer.address", "203.0.113.7"),
			attribute.String("http.method", "GET"),
			attribute.Int("http.status_code", 200),
		))
	span.End()

	ended := rec.Ended()
	if len(ended) != 1 {
		t.Fatalf("expected 1 ended span, got %d", len(ended))
	}
	got := map[attribute.Key]string{}
	method := ""
	for _, kv := range ended[0].Attributes() {
		if kv.Value.Type() == attribute.STRING {
			got[kv.Key] = kv.Value.AsString()
		}
		if kv.Key == "http.method" {
			method = kv.Value.AsString()
		}
	}
	for _, k := range []attribute.Key{"url.path", "url.query", "http.target", "client.address", "network.peer.address"} {
		if got[k] != REDACTED {
			t.Errorf("attr %q = %q, want %q", k, got[k], REDACTED)
		}
	}
	if method != "GET" {
		t.Errorf("http.method = %q, want GET (non-PII attrs must survive)", method)
	}
}

func TestTraceSampleRatio(t *testing.T) {
	cases := map[string]float64{
		"":     0.1,
		"0":    0,
		"0.25": 0.25,
		"1":    1,
		"1.0":  1,
		" 0.5": 0.5,
		"-0.1": 0.1, // out of range → default
		"2":    0.1, // out of range → default
		"abc":  0.1, // unparseable → default
	}
	for input, want := range cases {
		t.Setenv("COMAIL_TRACE_SAMPLE_RATIO", input)
		if got := traceSampleRatio(); got != want {
			t.Errorf("traceSampleRatio(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestSetupTracingNoopWithoutEndpoint(t *testing.T) {
	t.Setenv("COMAIL_OTLP_ENDPOINT", "")
	shutdown, err := SetupTracing(context.Background(), "unit-test")
	if err != nil {
		t.Fatalf("SetupTracing (no endpoint) returned error: %v", err)
	}
	if shutdown == nil {
		t.Fatal("shutdown func must be non-nil even in no-op mode")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("no-op shutdown returned error: %v", err)
	}
}

func TestSetupTracingInstallsExporter(t *testing.T) {
	// A bogus-but-valid endpoint URL: exporter creation does not dial, so
	// this should succeed and return a real shutdown func.
	t.Setenv("COMAIL_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	shutdown, err := SetupTracing(context.Background(), "unit-test")
	if err != nil {
		t.Fatalf("SetupTracing (with endpoint) returned error: %v", err)
	}
	if shutdown == nil {
		t.Fatal("shutdown func must be non-nil")
	}
	_ = shutdown(context.Background())
}

func TestSetupTracingExportsToCollectorPath(t *testing.T) {
	for _, tc := range []struct {
		name, endpointPath, wantPath string
	}{
		{"collector base URL", "", "/v1/traces"},
		{"explicit trace path", "/v1/traces", "/v1/traces"},
		{"custom collector path", "/collector/traces", "/collector/traces"},
		{"explicit root path", "/", "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan string, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.URL.Path
				body, err := io.ReadAll(r.Body)
				if err != nil || len(body) == 0 || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
					t.Errorf("invalid OTLP request: method=%s content-type=%s bytes=%d err=%v", r.Method, r.Header.Get("Content-Type"), len(body), err)
				}
				if r.URL.Path != tc.wantPath {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			provider, propagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
			defer otel.SetTracerProvider(provider)
			defer otel.SetTextMapPropagator(propagator)
			t.Setenv("COMAIL_OTLP_ENDPOINT", server.URL+tc.endpointPath)
			t.Setenv("COMAIL_TRACE_SAMPLE_RATIO", "1")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutdown, err := SetupTracing(ctx, "unit-test")
			if err != nil {
				t.Fatal(err)
			}
			_, span := otel.Tracer("unit-test").Start(ctx, "collector-path-test")
			span.End()
			if err := shutdown(ctx); err != nil {
				t.Errorf("flush trace: %v", err)
			}
			select {
			case got := <-requests:
				if got != tc.wantPath {
					t.Errorf("collector path = %q, want %q", got, tc.wantPath)
				}
			default:
				t.Error("collector received no trace")
			}
		})
	}
}
