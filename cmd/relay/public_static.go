// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Static public-site handlers: robots.txt, the in-process sitemap,
// and the favicon redirect.

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
)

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

// sitemapDocSlugs are the /docs/<slug> pages. Pinned here because the
// relay binary cannot read the frontend tree at runtime.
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
