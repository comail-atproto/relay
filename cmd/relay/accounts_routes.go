// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	assets "github.com/comail-atproto/comail-relay/web"
)

// buildAccountsSiteMux keeps Relay's protocol, mail, unsubscribe, and health routes.
// Account browser paths redirect to the configured Accounts origin; Relay
// does not render account pages.
func buildAccountsSiteMux(deps publicDeps, catchAll http.Handler, healthHandler, memberAPI http.Handler) *http.ServeMux {
	cfg := deps.cfg
	siteMux := http.NewServeMux()
	siteMux.Handle("/", catchAll)

	staticFS, _ := fs.Sub(assets.StaticFiles, "static")
	siteMux.Handle("/ui/static/", http.StripPrefix("/ui/static/", http.FileServer(http.FS(staticFS))))
	stylesFS, _ := fs.Sub(assets.StyleFiles, "styles")
	siteMux.Handle("/ui/styles/", http.StripPrefix("/ui/styles/", http.FileServer(http.FS(stylesFS))))

	accounts := accountsOrigin(cfg)
	for _, path := range []string{"/account", "/signup", "/recover", "/enroll", "/verify-email", "/auth/login"} {
		path := path
		siteMux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			redirectAccounts(w, r, accounts, r.URL.EscapedPath())
		})
	}
	siteMux.Handle("/account/", accountsRedirect(accounts))
	siteMux.Handle("/signup/", accountsRedirect(accounts))
	siteMux.Handle("/recover/", accountsRedirect(accounts))
	siteMux.Handle("/enroll/", accountsRedirect(accounts))
	siteMux.Handle("/auth/", accountsRedirect(accounts))
	// Expired OAuth callbacks must not pass their query to a browser redirect.
	siteMux.Handle("/account/build-handoff", http.NotFoundHandler())
	siteMux.Handle("/enroll/attest/callback", http.NotFoundHandler())
	siteMux.Handle("/u/", deps.unsubscriber.Handler())
	siteMux.Handle("/healthz", healthHandler)
	siteMux.HandleFunc("/version", buildinfo.Handler("relay"))
	if memberAPI != nil {
		siteMux.Handle("/member/status", memberAPI)
	}
	siteMux.HandleFunc("/robots.txt", handleRobotsTxt)
	siteMux.HandleFunc("/favicon.ico", handleFaviconICO)
	siteMux.HandleFunc("/sitemap.xml", releasedSitemapHandler(cfg.PublicFrontendDistDir, cfg.BuildersFrontendDistDir))

	if deps.submissions != nil {
		siteMux.HandleFunc("/v1/send", deps.submissions.HandleSendAPI)
		siteMux.HandleFunc("/v1/complaints", deps.submissions.HandleComplaintsAPI)
		siteMux.HandleFunc("/v1/events", deps.submissions.HandleEventsAPI)
		siteMux.HandleFunc("/v1/messages/{messageID}", deps.submissions.HandleMessageStatusAPI)
		siteMux.HandleFunc("/xrpc/email.atmos.sendMessage", deps.submissions.HandleXRPCSendMessage)
	}
	return siteMux
}

func accountsOrigin(cfg *RelayConfig) string {
	if cfg != nil && strings.TrimSpace(cfg.BuildConsoleBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(cfg.BuildConsoleBaseURL), "/")
	}
	return ""
}

func accountsRedirect(origin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectAccounts(w, r, origin, r.URL.EscapedPath())
	})
}

func redirectAccounts(w http.ResponseWriter, r *http.Request, origin, path string) {
	if origin == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	target := strings.TrimRight(origin, "/") + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
