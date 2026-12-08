// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Public HTTPS listener setup. Bundles the SNI-aware multi-host TLS
// config, the site mux (marketing + enrollment + OAuth attestation +
// recovery), the infra mux (unsubscribe + healthz), the public router,
// and the listener goroutine.

import (
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/comail-atproto/comail-relay/internal/frontenderrors"
	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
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

// robotsTxt is the crawler policy served at /robots.txt. Public
// marketing + docs are crawlable (discoverability is the goal for an
// open reputation service); member, operator, and API surfaces are
// disallowed because they're authenticated, per-user, or machine-only
// and carry no indexable value. To take the whole site out of search
// during a closed period, replace the body with "Disallow: /".
//
// The AI-training bot block opts the entire origin
// out of corpus collection by named scrapers that have publicly
// committed to honoring robots.txt for training-data exclusion. This
// is a policy signal — non-compliant scrapers ignore the directive
// regardless. The included list is the public consensus set
// (Anthropic, OpenAI, Google's Gemini opt-out, Common Crawl, Meta,
// ByteDance, Perplexity, Apple Intelligence, Amazon, Cohere) plus
// search-side AI assistants that some operators surprisingly find
// scraping aggressively.
const robotsTxt = `# AI-training and AI-assistant crawlers — opt-out via chainlink #821.
# These user-agents have publicly stated they honor robots.txt
# Disallow: / for training corpus exclusion. Non-compliant scrapers
# ignore this; that's their problem to defend, not ours.

User-agent: GPTBot
User-agent: ChatGPT-User
User-agent: OAI-SearchBot
User-agent: ClaudeBot
User-agent: anthropic-ai
User-agent: Claude-Web
User-agent: Claude-User
User-agent: Claude-SearchBot
User-agent: Google-Extended
User-agent: GoogleOther
User-agent: CCBot
User-agent: PerplexityBot
User-agent: Perplexity-User
User-agent: Bytespider
User-agent: FacebookBot
User-agent: Meta-ExternalAgent
User-agent: Meta-ExternalFetcher
User-agent: Applebot-Extended
User-agent: Amazonbot
User-agent: cohere-ai
User-agent: cohere-training-data-crawler
User-agent: Diffbot
User-agent: ImagesiftBot
User-agent: Omgilibot
User-agent: YouBot
User-agent: Timpibot
User-agent: DuckAssistBot
User-agent: MistralAI-User
User-agent: PanguBot
Disallow: /

# Default crawler policy: public surfaces crawlable, authenticated +
# operator + API + per-user paths disallowed.
User-agent: *
Disallow: /account
Disallow: /admin
Disallow: /api/
Disallow: /enroll
Disallow: /u/
Disallow: /verify-email

Sitemap: https://comail.at/sitemap.xml
`

// handleRobotsTxt serves the static crawler policy. GET/HEAD only;
// other methods get 405 so the route doesn't silently accept writes.
func handleRobotsTxt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, robotsTxt)
}

// sitemapBaseURL is the canonical public origin for <loc> entries.
// comail.at is the canonical site (atmospheremail.com 308-redirects
// here), so the sitemap advertises comail.at URLs to align with the
// canonical tags the frontend emits. Hardcoded for the same reason
// og:image is hardcoded in Layout.astro: there is one canonical origin.
const sitemapBaseURL = "https://comail.at"
const sitemapDocsBaseURL = "https://docs.comail.at"

// sitemapMarketingPaths lists public marketing and legal pages. Retired pages
// and Inbox application routes are excluded.
var sitemapMarketingPaths = []string{
	"/",
	"/about",
	"/aup",
	"/faq",
	"/privacy",
	"/privacy/data-deletion",
	"/security",
	"/terms",
}

// sitemapDocSlugs are the /docs/<slug> pages, one per Markdown entry in
// web-frontend/src/content/docs/docs/ (excluding index.md, which is the
// /docs overview). Pinned here because the relay binary cannot read the
// frontend tree at runtime; TestSitemap_CoversDocCollection cross-checks
// this list against that directory so a new doc page fails CI until it
// is added here.
var sitemapDocSlugs = []string{
	"abuse",
	"admin-api",
	"aliases",
	"api-keys",
	"atproto-and-marque",
	"auth-explained",
	"bounces",
	"categories-deep",
	"categories",
	"dkim-rotation",
	"dns",
	"dns-registrars",
	"events-api",
	"federation",
	"feedback-loop",
	"glossary",
	"governance",
	"isp-troubleshooting",
	"labels-deep",
	"labels",
	"limits",
	"quickstart-cli",
	"quickstart-go",
	"quickstart-node",
	"quickstart-python",
	"replies",
	"reputation-portability",
	"self-hosting",
	"send-api",
	"smtp",
	"spam-hygiene",
	"troubleshooting",
	"warming-explainer",
	"warming-strategy",
	"warming",
	"webhooks",
}

// sitemapURLEntry / sitemapURLSet model the sitemaps.org 0.9 schema for
// encoding/xml so <loc> values are escaped correctly.
type sitemapURLEntry struct {
	Loc string `xml:"loc"`
}

type sitemapURLSet struct {
	XMLName xml.Name          `xml:"urlset"`
	Xmlns   string            `xml:"xmlns,attr"`
	URLs    []sitemapURLEntry `xml:"url"`
}

// sitemapPaths returns every crawlable absolute path in stable order:
// marketing pages, the /docs overview, then each /docs/<slug>.
func sitemapPaths() []string {
	paths := make([]string, 0, len(sitemapMarketingPaths)+1+len(sitemapDocSlugs))
	paths = append(paths, sitemapMarketingPaths...)
	paths = append(paths, "/docs")
	for _, slug := range sitemapDocSlugs {
		paths = append(paths, "/docs/"+slug)
	}
	return paths
}

// buildSitemapXML renders the urlset document. The input is a static,
// known-good slice, so xml.Marshal cannot realistically fail; on the
// impossible error path it returns just the XML header rather than
// panicking inside a request handler.
func buildSitemapXML() string {
	set := sitemapURLSet{Xmlns: "http://www.sitemaps.org/schemas/sitemap/0.9"}
	for _, p := range sitemapPaths() {
		base := sitemapBaseURL
		if p == "/docs" || strings.HasPrefix(p, "/docs/") {
			base = sitemapDocsBaseURL
		}
		set.URLs = append(set.URLs, sitemapURLEntry{Loc: base + p})
	}
	body, err := xml.MarshalIndent(set, "", "  ")
	if err != nil {
		return xml.Header
	}
	return xml.Header + string(body) + "\n"
}

// handleSitemapXML serves the XML sitemap at /sitemap.xml. GET/HEAD
// only; other methods get 405 so the route can't silently accept writes.
func handleSitemapXML(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, buildSitemapXML())
}

// handleFaviconICO redirects /favicon.ico to the brand icon. No
// favicon.ico asset exists; the PNG brand mark at /cammie-icon.png is
// the canonical icon and is served on the public site. A 302 (not a
// permanent 301) keeps the door open for a future real favicon.ico
// without browsers hard-caching the redirect.
func handleFaviconICO(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Redirect(w, r, "/cammie-icon.png", http.StatusFound)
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
		infraMux.HandleFunc("/v1/events", submissions.HandleEventsAPI)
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

// hostOf extracts the lowercase host portion of a URL (no port). Falls
// back to the raw input when parsing fails — we use it only for log
// strings and host-aware metadata routing, where a parse error becoming
// the raw URL is louder than silently returning empty.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	h := strings.ToLower(u.Host)
	if i := strings.LastIndex(h, ":"); i != -1 {
		return h[:i]
	}
	return h
}

// newBuilderConsoleErrorAllowed selects console error pages for a valid account
// session on the configured Builder origin.
func newBuilderConsoleErrorAllowed(v *sessions.Verifier, builderURL string) func(*http.Request) bool {
	builderHost := hostOf(builderURL)
	sessionAllowed := newBuilderConsoleSessionAllowed(v)
	return func(r *http.Request) bool {
		if v == nil || builderHost == "" || r == nil {
			return false
		}
		requestHost := strings.ToLower(r.Host)
		if host, _, err := net.SplitHostPort(requestHost); err == nil {
			requestHost = host
		}
		if requestHost != builderHost {
			return false
		}
		return sessionAllowed(r)
	}
}

// newBuilderConsoleSessionAllowed evaluates the signed account cookie on its
// current host. It does not share cookies or grant a session on another host.
func newBuilderConsoleSessionAllowed(v *sessions.Verifier) func(*http.Request) bool {
	return func(r *http.Request) bool {
		if v == nil || r == nil {
			return false
		}
		cookie, err := r.Cookie(sessions.AccountSessionCookieName)
		if err != nil || cookie == nil || cookie.Value == "" {
			return false
		}
		verified, err := v.Verify(cookie.Value, r.UserAgent(), sessions.FlowEnrollAuth)
		if err != nil || verified == nil || verified.DID == "" {
			return false
		}
		return true
	}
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
