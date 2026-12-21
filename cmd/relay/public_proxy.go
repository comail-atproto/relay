// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Secure reverse proxy for proxy-role public hosts.

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// buildHostReverseProxy forwards requests for inboundHost to its configured origin.
// The public listener handles TLS before requests reach this handler.
func buildHostReverseProxy(inboundHost, proxyTo string) http.Handler {
	upstream, err := url.Parse(proxyTo)
	if err != nil {
		log.Fatalf("publicDomains: proxyTo=%q: %v", proxyTo, err)
	}
	return newSecureReverseProxy(inboundHost, upstream, proxyTo)
}

// newSecureReverseProxy builds a reverse proxy that validates upstream TLS
// certificates against the system trust store (TLS 1.2+, InsecureSkipVerify
// false) with bounded dial and response timeouts. On upstream failure it
// returns HTTP 502 and logs only upstreamLabel and inboundHost, omitting the
// request path and query string so mailbox identifiers are not logged.
func newSecureReverseProxy(inboundHost string, upstream *url.URL, upstreamLabel string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: newProxyDirector(inboundHost, upstream),
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("public.proxy.upstream_error: upstream=%s host=%s error=%v", upstreamLabel, inboundHost, err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}

// newProxyDirector rewrites requests for the upstream origin while preserving
// the original path and query string. Setting req.Host alongside req.URL.Host
// makes the outbound Host header and TLS SNI match the upstream certificate.
// Client-supplied X-Forwarded-Host and X-Forwarded-Proto headers are deleted
// before setting inboundHost and "https" so clients cannot spoof upstream URLs.
// httputil.ReverseProxy appends the client IP to X-Forwarded-For.
func newProxyDirector(inboundHost string, upstream *url.URL) func(*http.Request) {
	return func(req *http.Request) {
		req.URL.Scheme = upstream.Scheme
		req.URL.Host = upstream.Host
		req.Host = upstream.Host
		req.Header.Del("X-Forwarded-Host")
		req.Header.Del("X-Forwarded-Proto")
		req.Header.Set("X-Forwarded-Host", inboundHost)
		req.Header.Set("X-Forwarded-Proto", "https")
	}
}
