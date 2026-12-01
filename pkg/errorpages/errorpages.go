// SPDX-License-Identifier: AGPL-3.0-or-later

// Package errorpages provides an HTTP middleware that substitutes the
// Astro-built dist/404.html and dist/500.html shells for downstream
// 404 and 500 status codes whenever the client accepted HTML.
//
// Each caller supplies its selected frontend directory. Error rendering is
// shared by the web UI and Relay's public listeners.
package errorpages

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Wrap returns a handler that delegates to next but substitutes the
// Astro-built dist/404.html and dist/500.html shells whenever next
// emits a 404 or 500 status code AND the client accepted HTML.
// Non-browser clients (curl with default Accept, JSON APIs, uptime
// probes) keep the original plain-text response so error telemetry
// and scripted clients aren't disturbed by HTML payloads.
//
// distRoot points at the same web-frontend/dist tree the static
// handler reads from. An empty or missing tree falls back to the
// next handler's verbatim response, so an unbuilt dev box still
// serves http.NotFound's plain body rather than blanking out.
//
// Panics inside next are recovered, logged, and rendered as 500 via
// the same shell-substitution path. Without this, a panic in any
// downstream Templ handler would surface as Go's default "Internal
// Server Error" plain text — useless context for users and visually
// jarring against the rest of the site.
func Wrap(next http.Handler, distRoot string) http.Handler {
	return WrapWithConsole(next, distRoot, nil)
}

// WrapWithConsole behaves like Wrap and additionally selects the builder-
// console error shells when consoleAllowed returns true for the request.
// Callers must make consoleAllowed an authoritative server-side decision
// (valid account session + live builders-console gate), not a client hint.
// If a console shell is absent from the dist tree, the public shell remains
// the safe fallback.
func WrapWithConsole(next http.Handler, distRoot string, consoleAllowed func(*http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acceptsHTML(r) {
			next.ServeHTTP(w, r)
			return
		}

		iw := newInterceptingWriter(w)
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("errorpages.handler_panic path=%s err=%v", r.URL.Path, rec)
					if !iw.wroteHead {
						iw.WriteHeader(http.StatusInternalServerError)
					}
				}
			}()
			next.ServeHTTP(iw, r)
		}()

		if !iw.intercept {
			return
		}

		statusName := "404"
		if iw.status == http.StatusInternalServerError {
			statusName = "500"
		}
		if consoleAllowed != nil && consoleAllowed(r) {
			consoleShell := filepath.Join("account", "console", "error-shells", statusName, "index.html")
			if serveErrorShell(w, distRoot, consoleShell, iw.status) {
				return
			}
		}
		shell := statusName + ".html"
		if serveErrorShell(w, distRoot, shell, iw.status) {
			return
		}
		// No shell on disk — fall back to the buffered downstream response
		// so behavior degrades to the pre-wrap baseline (Go's plain text).
		iw.flushIntercepted()
	})
}

// acceptsHTML reports whether r is asking for HTML content. Gates only
// on the Accept header — POST clients with Accept: text/html (e.g. a
// form submission that errors) still get a styled error page, since
// the response is what they would render in their browser tab.
func acceptsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	return strings.Contains(accept, "text/html")
}

// serveErrorShell reads the named shell from distRoot and writes it
// with the given status. Returns true on success (caller is done),
// false when the file is absent or unreadable (caller falls back).
func serveErrorShell(w http.ResponseWriter, distRoot, shell string, status int) bool {
	if distRoot == "" {
		return false
	}
	full := filepath.Join(distRoot, shell)
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		return false
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return false
	}
	// The intercepting writer buffered any downstream headers in its
	// own map, so the outer writer still has whatever upstream
	// middleware put on it (trace IDs, request-correlation headers,
	// etc.). Set only the two headers we own — Content-Type for the
	// substituted body, Cache-Control to mirror the live HTML shells
	// served by staticHandler.serveFile so revalidation behaves the
	// same across error and success responses.
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(data)
	return true
}

// interceptingWriter buffers a downstream handler's headers and body
// when the handler signals 404 or 500, so the wrapping handler can
// substitute its own response. For any other status the buffered
// headers are flushed and subsequent writes pass through to the
// underlying ResponseWriter unchanged.
//
// Methods on http.ResponseWriter that aren't part of the core
// interface (Hijacker, Flusher, Pusher) are intentionally not
// forwarded — the error-page wrapper only sits in front of the
// site mux's plain HTTP handlers, none of which need those upgrades.
type interceptingWriter struct {
	http.ResponseWriter
	header    http.Header
	status    int
	intercept bool
	wroteHead bool
	buffered  bytes.Buffer
}

func newInterceptingWriter(w http.ResponseWriter) *interceptingWriter {
	return &interceptingWriter{
		ResponseWriter: w,
		header:         make(http.Header),
		status:         http.StatusOK,
	}
}

func (w *interceptingWriter) Header() http.Header {
	return w.header
}

func (w *interceptingWriter) WriteHeader(status int) {
	if w.wroteHead {
		return
	}
	w.wroteHead = true
	w.status = status
	if status == http.StatusNotFound || status == http.StatusInternalServerError {
		w.intercept = true
		return
	}
	copyHeader(w.ResponseWriter.Header(), w.header)
	w.ResponseWriter.WriteHeader(status)
}

func (w *interceptingWriter) Write(p []byte) (int, error) {
	if !w.wroteHead {
		w.WriteHeader(http.StatusOK)
	}
	if w.intercept {
		return w.buffered.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

// flushIntercepted writes the buffered headers, status, and body to
// the underlying writer unchanged. Used when no Astro shell is
// available so behavior degrades to the unwrapped downstream output.
func (w *interceptingWriter) flushIntercepted() {
	copyHeader(w.ResponseWriter.Header(), w.header)
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(w.buffered.Bytes())
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		dst[k] = append(dst[k][:0:0], vs...)
	}
}
