// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func textHandler(ct, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		_, _ = io.WriteString(w, body)
	})
}

func TestGzipMiddleware_CompressesText(t *testing.T) {
	body := strings.Repeat("<div>comail ops dashboard</div>", 50)
	h := gzipMiddleware(textHandler("text/html; charset=utf-8", body))

	req := httptest.NewRequest("GET", "/ui/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Error("Vary: Accept-Encoding not set")
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	got, _ := io.ReadAll(gr)
	if string(got) != body {
		t.Errorf("decompressed body mismatch (len got=%d want=%d)", len(got), len(body))
	}
	if rec.Body.Len() >= len(body) {
		t.Errorf("compressed size %d not smaller than original %d", rec.Body.Len(), len(body))
	}
}

func TestGzipMiddleware_SkipsWithoutAcceptEncoding(t *testing.T) {
	body := "<html>hi</html>"
	h := gzipMiddleware(textHandler("text/html", body))
	req := httptest.NewRequest("GET", "/ui/", nil) // no Accept-Encoding
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Error("must not gzip when client did not advertise gzip")
	}
	if rec.Body.String() != body {
		t.Errorf("body = %q, want %q", rec.Body.String(), body)
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Error("Vary must be set even on the passthrough path")
	}
}

func TestGzipMiddleware_SkipsNonText(t *testing.T) {
	// A 1x1 PNG-ish payload with an image content-type must pass through.
	body := "\x89PNG\r\n\x1a\n" + strings.Repeat("x", 200)
	h := gzipMiddleware(textHandler("image/png", body))
	req := httptest.NewRequest("GET", "/ui/static/cammie.png", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Error("image/png must not be gzipped")
	}
	if rec.Body.String() != body {
		t.Error("non-text body altered")
	}
}

func TestGzipMiddleware_NoDoubleEncode(t *testing.T) {
	h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip") // handler already encoded
		_, _ = io.WriteString(w, "already-gzipped-bytes")
	}))
	req := httptest.NewRequest("GET", "/ui/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Body.String() != "already-gzipped-bytes" {
		t.Error("must not re-compress a response that already set Content-Encoding")
	}
}
