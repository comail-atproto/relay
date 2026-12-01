// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

type applicationServices struct{ operator http.Handler }

func newApplicationProxy(origin string) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("application origin must be a plain loopback HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || u.Port() == "" {
		return nil, errors.New("application origin requires a loopback IP and explicit port")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = r.In.Host
			// Authentication remains in the owner. Forwarded identity headers
			// never grant privileges; signed session and bearer headers survive.
			r.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			log.Print("application proxy unavailable")
			http.Error(w, "application temporarily unavailable", http.StatusServiceUnavailable)
		},
	}
	return proxy, nil
}

func newApplicationServices(cfg *RelayConfig) (*applicationServices, error) {
	apps := &applicationServices{}
	if cfg.OperatorAppURL != "" {
		owner, err := newApplicationProxy(cfg.OperatorAppURL)
		if err != nil {
			return nil, err
		}
		apps.operator = owner
	}
	return apps, nil
}
func (apps *applicationServices) Close() {}
func routePrivateApplications(apps *applicationServices, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics/operator" && r.Method == http.MethodGet {
			if apps == nil || apps.operator == nil {
				http.NotFound(w, r)
				return
			}
			probe := r.Clone(r.Context())
			probe.URL.Path, probe.URL.RawPath = "/metrics", ""
			probe.Header.Del("Authorization")
			apps.operator.ServeHTTP(w, probe)
			return
		}
		if operatorBrowserRequest(r) {
			if r.Header.Get("Authorization") != "" {
				http.NotFound(w, r)
				return
			}
			if apps == nil || apps.operator == nil {
				http.NotFound(w, r)
				return
			}
			apps.operator.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Browser administration is owned by the optional Operator endpoint. Machine
// APIs retain their local authentication and authorization checks.
func operatorBrowserRequest(r *http.Request) bool {
	path := r.URL.Path
	for _, prefix := range []string{"/ui", "/operator", "/account"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	if path == "/" {
		return true
	}
	if path != "/admin" && !strings.HasPrefix(path, "/admin/") {
		return false
	}
	if path == "/admin/flags/ui/override" || strings.HasSuffix(path, "/ack-ui") {
		return true
	}
	if r.Header.Get("Authorization") != "" {
		return false
	}
	if path == "/admin/flags/report" || path == "/admin/flags/override" || path == "/admin/flags/overrides" {
		return false
	}
	if path == "/admin/flags" && r.URL.Query().Get("format") == "json" {
		return false
	}
	if (path == "/admin/sentinel" || strings.HasPrefix(path, "/admin/sentinel/")) && !wantsHTML(r) {
		return false
	}
	return wantsHTML(r) || r.Header.Get("HX-Request") == "true"
}
