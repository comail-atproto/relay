// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"compress/gzip"
	"net/http"
	"strings"
	"sync"
)

// gzipMiddleware compresses allowlisted *text* responses for gzip-capable
// clients (chainlink #1285). The admin dashboard ships ~159 KB of uncompressed
// pico+htmx+CSS+HTML per cold load; gzip cuts that to ~34 KB. Non-text or
// already-encoded responses (images, /metrics is text and IS compressed) pass
// through untouched, and Vary: Accept-Encoding is always set so shared caches
// key correctly.
//
// Deliberately stdlib-only (no new dependency / vendor churn) and deliberately
// WITHOUT a Flusher: the admin server has no SSE/streaming handlers, so hiding
// Flusher can't break anything, and exposing one would require flushing the
// gzip writer mid-stream. If a streaming admin endpoint is ever added, this
// must grow a Flush() that flushes g.gz then the underlying Flusher.
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.finish()
		next.ServeHTTP(gw, r)
	})
}

var gzipPool = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
	return w
}}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	decided     bool
	compressing bool
}

// Unwrap lets http.ResponseController reach the underlying net/http writer.
// Long-running machine endpoints use it to extend their write deadline
// without weakening the admin server's default timeout for every route.
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

// decide picks compress-vs-passthrough on the first write, based on the
// response Content-Type (sniffed from the body when the handler didn't set it,
// mirroring net/http). Headers are mutated BEFORE the underlying writer flushes
// them.
func (g *gzipResponseWriter) decide(firstWrite []byte) {
	g.decided = true
	h := g.Header()
	ct := h.Get("Content-Type")
	if ct == "" && len(firstWrite) > 0 {
		ct = http.DetectContentType(firstWrite)
		h.Set("Content-Type", ct)
	}
	if h.Get("Content-Encoding") != "" || !compressibleContentType(ct) {
		return // pass through unchanged
	}
	h.Del("Content-Length") // compressed length differs; let it chunk
	h.Set("Content-Encoding", "gzip")
	gz := gzipPool.Get().(*gzip.Writer)
	gz.Reset(g.ResponseWriter)
	g.gz = gz
	g.compressing = true
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if !g.decided {
		g.decide(nil)
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.decided {
		g.decide(b)
	}
	if g.compressing {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func (g *gzipResponseWriter) finish() {
	if g.gz != nil {
		_ = g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

// compressibleContentType allowlists the text types worth gzipping. Images,
// fonts, and already-compressed payloads are excluded.
func compressibleContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	for _, p := range []string{
		"text/html",
		"text/css",
		"text/plain",
		"text/javascript",
		"application/javascript",
		"application/json",
		"image/svg+xml",
		"application/xml",
		"text/xml",
	} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}
