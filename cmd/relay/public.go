// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Public HTTPS listener startup. It wires the site and infra handlers into
// the public router and starts the HTTPS and loopback HTTP listeners.
// Route assembly lives in public_routes.go; static handlers in
// public_static.go.

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/comail-atproto/comail-relay/internal/frontenderrors"
	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/errorpages"
	"github.com/comail-atproto/comail-relay/pkg/obs"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// PublicDomain describes a single host served on the public HTTPS listener.
// Each host can have its own TLS cert (via SNI) and a role that determines
// what handlers it answers.
type PublicDomain struct {
	Host       string `json:"host"`       // SNI / Host header match, e.g. "atmosphereemail.org"
	CertFile   string `json:"certFile"`   // path to TLS cert (fullchain)
	KeyFile    string `json:"keyFile"`    // path to TLS private key
	Role       string `json:"role"`       // "site", "infra", "redirect", "proxy", "console", "docs", or "mta-sts"
	RedirectTo string `json:"redirectTo"` // for Role=="redirect": target URL prefix, e.g. "https://atmosphereemail.org"
	// RedirectCode overrides the default 301 used by redirect-role hosts.
	// Set to 308 on the comail.at cutover for atmospheremail.com so any
	// POST that lands during the grace window preserves its method+body.
	RedirectCode int `json:"redirectCode,omitempty"`
	// RedirectExcept lists exact paths that bypass the redirect and are
	// served by the site handler instead. Used by the comail.at cutover
	// to keep the legacy /.well-known/atproto-oauth-client-metadata.json
	// resolvable on atmospheremail.com.
	RedirectExcept []string `json:"redirectExcept,omitempty"`
	// ProxyTo is the upstream origin for a proxy-role host. Relay terminates
	// public TLS and forwards requests to this origin, which is not exposed
	// directly. The upstream certificate is validated against the system pool.
	// Required for Role=="proxy"; empty for other roles.
	ProxyTo string `json:"proxyTo,omitempty"`
}

// publicDeps gathers everything setupPublicServer needs from main().
type publicDeps struct {
	cfg          *RelayConfig
	adminAPI     *admin.API
	unsubscriber *relay.Unsubscriber
	store        *relaystore.Store
	metrics      *relay.Metrics
	tlsConfig    *tls.Config // SMTP TLS config reused as legacy single-cert fallback
	submissions  *submissionHandler
	// httpsListener, when non-nil, is a systemd socket-activated listener for
	// :443 that the server serves via ServeTLS instead of binding its own, so
	// the public HTTPS socket survives restarts (#1232). Nil = bind PublicAddr.
	httpsListener net.Listener
}

// publicSetup holds enabled public listeners.
//
// HTTPServer is the literal-loopback backend bound on PublicHTTPAddr. Its
// TLS ingress must preserve Host so PublicDomains retains its routing gates.
type publicSetup struct {
	Server     *http.Server
	HTTPServer *http.Server
}

// setupPublicServer wires the site and infra routes. Direct HTTPS uses SNI cert
// routing; the loopback backend relies on its TLS ingress. The listener starts
// before return, and its server is returned for Shutdown at process exit.
func setupPublicServer(deps publicDeps) publicSetup {
	cfg := deps.cfg
	// Disable the public surface entirely if there is neither a TLS
	// listener (PublicAddr) nor a loopback backend (PublicHTTPAddr), or
	// if we lack an unsubscriber to serve /u/ requests.
	if (cfg.PublicAddr == "" && cfg.PublicHTTPAddr == "") || deps.unsubscriber == nil {
		return publicSetup{}
	}

	metrics := deps.metrics
	_, sessionVerifier := loadSessionAuth(cfg)
	healthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.store.Ping(r.Context()) != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	catchAll := buildPublicArtifactHandler(cfg)
	siteMux := buildAccountsSiteMux(deps, catchAll, healthHandler, memberStatusSiteHandler(cfg, deps.adminAPI))

	infraMux := buildInfraMux(deps.unsubscriber, deps.submissions, healthHandler, deps.adminAPI)

	builderConsoleAllowed := newBuilderConsoleErrorAllowed(sessionVerifier, cfg.BuildConsoleBaseURL)
	publicHandler, publicTLS := buildPublicHandlerAndTLS(cfg, deps.tlsConfig, siteMux, infraMux, builderConsoleAllowed)

	// Styled-error-page interceptor substitutes the released 404 and 500
	// shells for matching browser requests from Relay's in-process handlers.
	// Empty cfg.FrontendDistDir leaves the wrapper as a
	// transparent passthrough (dev-box parity).
	if frontenderrors.Ready(cfg.PublicFrontendDistDir, cfg.BuildersFrontendDistDir) {
		publicHandler = frontenderrors.Wrap(publicHandler, cfg.PublicFrontendDistDir, cfg.BuildersFrontendDistDir, builderConsoleAllowed)
	} else {
		publicHandler = errorpages.WrapWithConsole(publicHandler, cfg.FrontendDistDir, builderConsoleAllowed)
	}

	// Maintenance gate. When /var/lib/atmos-relay/maintenance.flag (or
	// {StateDir}/maintenance.flag on staging / dev) exists, the gate
	// returns 503 + a styled "we'll be right back" page for every
	// request except /healthz and /version. Wraps the public handler
	// only — SMTP submission on :587 is unaffected by the toggle, so
	// queued mail keeps flowing during the maintenance window.
	//
	// Sits OUTSIDE the errorpages wrap so a maintenance 503 isn't
	// rewritten as a 500 shell; whitelisted paths (/healthz, /version)
	// still pass through the errorpages layer on their way to the
	// downstream handler, but those endpoints don't emit 404/500 so
	// the wrap is a no-op for them.
	maintenanceFlag := filepath.Join(cfg.StateDir, "maintenance.flag")
	if gate, gateErr := newMaintenanceGate(maintenanceFlag, publicHandler); gateErr == nil {
		publicHandler = gate
	} else {
		log.Printf("maintenance.gate_init_failed err=%v (continuing without gate)", gateErr)
	}

	server := startPublicHTTPSListener(cfg, metrics, publicHandler, publicTLS, deps.httpsListener)
	httpServer := startPublicHTTPListener(cfg, metrics, publicHandler)

	return publicSetup{Server: server, HTTPServer: httpServer}
}

// loadSessionAuth keeps member authentication on Relay. New sessions always
// use Ed25519 so Accounts can verify them without receiving a signing key;
// existing HMAC cookies remain readable during the console move.
func loadSessionAuth(cfg *RelayConfig) (*sessions.Issuer, *sessions.Verifier) {
	if cfg.SessionSecretFile == "" {
		log.Printf("sessions.disabled: legacy random-ID sessions cannot cross the Relay-to-Accounts handoff")
		return nil, nil
	}
	secret, err := loadSessionSecret(cfg.SessionSecretFile)
	if err != nil {
		log.Fatalf("sessions.load: %v", err)
	}
	// Member sessions have a 30-day idle ceiling. Account handlers may refresh
	// active sessions through the authentication authority.
	issuer, verifier, err := sessions.NewMemberKeyPair(secret, 30*24*time.Hour)
	if err != nil {
		log.Fatalf("sessions.member_key: %v", err)
	}
	return issuer, verifier
}

// startPublicHTTPSListener starts the public HTTPS listener goroutine
// and returns the *http.Server for graceful Shutdown at process exit.
// Returns nil when any of the prerequisites are missing (no handler,
// no TLS config, or no PublicAddr).
func startPublicHTTPSListener(cfg *RelayConfig, metrics *relay.Metrics, publicHandler http.Handler, publicTLS *tls.Config, httpsListener net.Listener) *http.Server {
	if publicHandler == nil || publicTLS == nil || cfg.PublicAddr == "" {
		return nil
	}
	server := &http.Server{
		Addr: cfg.PublicAddr,
		// Order: security headers outermost so HSTS lands on every
		// response including 4xx/5xx and redirects. Metrics inside so
		// the histogram observes the inner handler's true status —
		// security-headers is header-only and doesn't perturb status
		// or duration. Staging plain-HTTP listener intentionally
		// skips HSTS per RFC 6797 §7.2 (no STS over non-secure
		// transport).
		// otelhttp outermost so the server span covers the whole request
		// (incl. security headers + metrics middleware). No-op tracer
		// until COMAIL_OTLP_ENDPOINT is set.
		Handler:      otelhttp.NewHandler(obs.RequestLog(withSecurityHeaders(metrics.HTTPMiddleware(publicHandler))), "relay.public"),
		TLSConfig:    publicTLS,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	publicErrCh := make(chan error, 1)
	relay.GoSafe("public.serve", func() {
		if httpsListener != nil {
			// ServeTLS with empty cert/key args uses server.TLSConfig — i.e. the
			// SNI GetCertificate / CertReloader already set on publicTLS — rather
			// than LoadX509KeyPair, so multi-host SNI + ACME renewals are
			// preserved on the inherited socket (#1232).
			log.Printf("public HTTPS serving socket-activated listener (%s)", cfg.PublicAddr)
			if err := server.ServeTLS(httpsListener, "", ""); err != nil && err != http.ErrServerClosed {
				publicErrCh <- err
			}
			return
		}
		log.Printf("public HTTPS listening on %s", cfg.PublicAddr)
		if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			publicErrCh <- err
		}
	})
	relay.GoSafe("public.errwatch", func() {
		if err := <-publicErrCh; err != nil {
			log.Fatalf("public server: %v", err)
		}
	})
	return server
}

// startPublicHTTPListener serves the same host routes and access gates behind
// owned TLS ingress. Configuration accepts only literal loopback endpoints.
func startPublicHTTPListener(cfg *RelayConfig, metrics *relay.Metrics, publicHandler http.Handler) *http.Server {
	if !cfg.usesPublicHTTPBackend() {
		return nil
	}
	httpServer := &http.Server{
		Addr:         cfg.PublicHTTPAddr,
		Handler:      metrics.HTTPMiddleware(publicHandler),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	httpErrCh := make(chan error, 1)
	relay.GoSafe("public.serve_http", func() {
		log.Printf("public loopback HTTP behind owned TLS ingress listening on %s", cfg.PublicHTTPAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			httpErrCh <- err
		}
	})
	relay.GoSafe("public.serve_http.errwatch", func() {
		if err := <-httpErrCh; err != nil {
			log.Fatalf("public http server: %v", err)
		}
	})
	return httpServer
}
