// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Public HTTP route assembly. Builds the infra mux, picks SNI versus
// legacy TLS modes, and maps configured host roles.

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// memberStatusSiteHandler exposes the narrow authenticated member-status
// surface on siteMux only when siteMux is itself the public fallback: staging
// serves it directly and legacy single-certificate mode routes every host to
// it. Production SNI mode has a dedicated infra mux and must not widen this
// API onto the marketing host.
func memberStatusSiteHandler(cfg *RelayConfig, memberAPI http.Handler) http.Handler {
	if cfg == nil || memberAPI == nil {
		return nil
	}
	if cfg.IsStaging() || len(cfg.PublicDomains) == 0 {
		return memberAPI
	}
	return nil
}

// buildInfraMux builds the narrow infra-host mux. The List-Unsubscribe
// header points here by design (PublicBaseURL), so /u/ must remain
// addressable, but we deliberately don't serve the marketing UI on the
// infra host. /version + /healthz are kept reachable for monitoring,
// /member/status mounts when memberAPI is provided, and submission
// endpoints (/v1/send, /v1/events, /internal/pds-submission*, and
// /xrpc/email.atmos.sendMessage) mount only when a submissionHandler
// is wired. The catch-all returns 404 so a misdirected marketing
// request fails loudly.
func buildInfraMux(unsubscriber *relay.Unsubscriber, submissions *submissionHandler, healthHandler, memberAPI http.Handler) *http.ServeMux {
	infraMux := http.NewServeMux()
	infraMux.Handle("/u/", unsubscriber.Handler())
	infraMux.Handle("/healthz", healthHandler)
	infraMux.HandleFunc("/version", buildinfo.Handler("relay"))
	// API-key-authenticated member status must live on the public infra host:
	// SMTP safety rejections and member webhooks direct senders here. Mounting
	// only the admin listener made that remediation unreachable in production.
	// The exact mux registration exposes no other adminAPI route.
	if memberAPI != nil {
		infraMux.Handle("/member/status", memberAPI)
	}
	if submissions != nil {
		infraMux.HandleFunc("/v1/send", submissions.HandleSendAPI)
		infraMux.HandleFunc("/internal/pds-submission", submissions.HandlePDSSubmission)
		infraMux.HandleFunc("/internal/pds-submission/capabilities", submissions.HandlePDSCapabilities)
		infraMux.HandleFunc("/internal/pds-submission/allowance", submissions.HandlePDSSendingAllowance)
		infraMux.HandleFunc("/v1/complaints", submissions.HandleComplaintsAPI)
		infraMux.HandleFunc("/v1/events", submissions.HandleEventsAPI)
		infraMux.HandleFunc("/v1/messages/{messageID}", submissions.HandleMessageStatusAPI)
		infraMux.HandleFunc("/xrpc/email.atmos.sendMessage", submissions.HandleXRPCSendMessage)
	}
	infraMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	return infraMux
}

// buildPublicHandlerAndTLS picks between SNI-aware multi-host TLS and
// legacy single-cert mode. SNI mode wires one CertReloader per
// PublicDomain so ACME renewals reload without a process restart.
// Legacy mode falls back to the SMTP TLS config when
// no PublicDomains entries are configured. A validated loopback HTTP backend
// uses the same host router without local certificates: its HTTPS ingress
// terminates TLS. Returns nil handler and nil TLS when no listener is usable.
func buildPublicHandlerAndTLS(cfg *RelayConfig, smtpTLS *tls.Config, siteMux, infraMux http.Handler, builderConsoleAllowed func(*http.Request) bool) (http.Handler, *tls.Config) {
	httpOnlyBackend := cfg.PublicAddr == "" && cfg.usesPublicHTTPBackend()
	if len(cfg.PublicDomains) > 0 {
		// Build a SNI-aware cert map. One CertReloader per PublicDomain;
		// the TLS stack picks the right one via ClientHelloInfo.ServerName.
		// Each reloader independently restats its cert file on each
		// handshake (mtime poll), so an ACME renewal for any single
		// domain is picked up without a process restart.
		reloaderByHost := make(map[string]*relay.CertReloader, len(cfg.PublicDomains))
		routes := make(map[string]relay.HostRoute, len(cfg.PublicDomains))
		var fallback *relay.CertReloader
		for _, pd := range cfg.PublicDomains {
			role, err := parseHostRole(pd.Role)
			if err != nil {
				log.Fatalf("publicDomains: host=%s: %v", pd.Host, err)
			}
			route := relay.HostRoute{
				Role:           role,
				RedirectTo:     pd.RedirectTo,
				RedirectCode:   pd.RedirectCode,
				RedirectExcept: pd.RedirectExcept,
			}
			// A proxy-role host forwards to its upstream origin via an
			// *httputil.ReverseProxy. ProxyTo is required: an empty
			// upstream would otherwise build a proxy to an empty URL and
			// 500 every request, so fail loudly at startup instead
			// (mirroring the role-validation posture above).
			if role == relay.RoleProxy {
				if pd.ProxyTo == "" {
					log.Fatalf("publicDomains: host=%s: role=proxy requires proxyTo", pd.Host)
				}
				route.Proxy = buildHostReverseProxy(pd.Host, pd.ProxyTo)
			}
			routes[pd.Host] = route
			if httpOnlyBackend || pd.CertFile == "" || pd.KeyFile == "" {
				// The configured HTTPS ingress owns TLS. Other hosts may
				// inherit a wildcard cert when their cert paths are empty.
				continue
			}
			// NewCertReloader never returns an error in the current
			// implementation (it logs first-boot-missing-file rather
			// than failing), so the per-host reloader is always built
			// even if the cert isn't on disk yet. The reloader will
			// pick the cert up on the next GetCertificate after ACME
			// drops the file in place.
			reloader, err := relay.NewCertReloader(pd.CertFile, pd.KeyFile)
			if err != nil {
				log.Printf("public.tls_unavailable: host=%s error=%v (domain will fail TLS handshake until cert is provisioned)", pd.Host, err)
				continue
			}
			reloaderByHost[strings.ToLower(pd.Host)] = reloader
			if fallback == nil {
				fallback = reloader
			}
			log.Printf("public.tls_reloader: host=%s cert=%s key=%s (live-reload via mtime poll)",
				pd.Host, pd.CertFile, pd.KeyFile)
		}
		var publicTLS *tls.Config
		if !httpOnlyBackend {
			if fallback == nil {
				log.Fatalf("publicDomains: at least one domain must have a loadable cert")
			}
			sniReloader, err := relay.NewSNICertReloader(reloaderByHost, fallback)
			if err != nil {
				log.Fatalf("public.tls_sni_reloader: %v", err)
			}
			publicTLS = &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: sniReloader.GetCertificate,
			}
			log.Printf("public.tls_sni_reloader.ready: hosts=%v", sniReloader.Hosts())
		}
		// Default fallback = siteMux — misdirected requests to unknown
		// hosts get the marketing site, not a 404.
		publicHandler := relay.NewPublicRouter(routes, siteMux, infraMux, siteMux)
		// Cutover: once the builder console is served on build.comail.at,
		// 301 legacy /account/console[/*] hits on the marketing host to the
		// subdomain. Only when the subdomain is configured — empty leaves the
		// legacy paths served in place (safe no-op before the subdomain ships).
		if cfg.BuildConsoleBaseURL != "" {
			publicHandler.SetConsoleRedirect(cfg.BuildConsoleBaseURL)
		}
		publicHandler.SetConsoleAccess(builderConsoleAllowed)
		publicHandler.SetConsoleLogoutIntent(sessions.BuildersLogoutRequested)
		if cfg.DocsBaseURL != "" {
			publicHandler.SetDocsRedirect(cfg.DocsBaseURL)
		}
		for h, r := range routes {
			log.Printf("public.route: host=%s role=%d redirect_to=%s", h, r.Role, r.RedirectTo)
		}
		return publicHandler, publicTLS
	}
	if httpOnlyBackend {
		return siteMux, nil
	}
	// Legacy single-cert mode: every Host gets the full site handler.
	if smtpTLS == nil {
		log.Printf("public.tls_unavailable: skipping public listener (no cert and no publicDomains)")
		return nil, nil
	}
	log.Printf("public.mode: legacy_single_cert")
	return siteMux, smtpTLS
}

func parseHostRole(s string) (relay.HostRole, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "site":
		return relay.RoleSite, nil
	case "infra":
		return relay.RoleInfra, nil
	case "redirect":
		return relay.RoleRedirect, nil
	case "proxy":
		return relay.RoleProxy, nil
	case "console":
		return relay.RoleConsole, nil
	case "docs":
		return relay.RoleDocs, nil
	case "mta-sts":
		return relay.RoleMTASTS, nil
	default:
		return 0, fmt.Errorf("unknown role %q (must be site, infra, redirect, proxy, console, docs, or mta-sts)", s)
	}
}
