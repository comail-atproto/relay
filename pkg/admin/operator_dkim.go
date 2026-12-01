// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"html/template"
	"log"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// operatorDKIMView bundles the fields rendered on /admin/operator/dkim.
// Separate from relay.DKIMKeys so we never accidentally surface the private
// halves.
type operatorDKIMView struct {
	Domain      string
	Selector    string
	RSASelector string
	EdSelector  string
	RSADNSName  string
	EdDNSName   string
	RSADNSValue string
	EdDNSValue  string
}

// SetOperatorDKIM attaches the operator DKIM keys to the admin API and
// registers the GET /admin/operator/dkim route. Kept as a post-construction
// setter so the existing NewComplete signature stays stable; passing keys
// through every constructor variant would churn callers that don't care
// about operator DKIM (tests, etc.).
func (a *API) SetOperatorDKIM(keys *relay.DKIMKeys, domain string) {
	if keys == nil || domain == "" {
		return
	}
	a.operatorDKIMKeys = keys
	a.operatorDKIMDomain = domain
	a.mux.HandleFunc("/admin/operator/dkim", a.handleOperatorDKIM)
}

func (a *API) handleOperatorDKIM(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.operatorDKIMKeys == nil {
		http.Error(w, "operator DKIM not configured", http.StatusNotFound)
		return
	}

	v := operatorDKIMView{
		Domain:      a.operatorDKIMDomain,
		Selector:    a.operatorDKIMKeys.Selector,
		RSASelector: a.operatorDKIMKeys.RSASelectorName(),
		EdSelector:  a.operatorDKIMKeys.EdSelectorName(),
		RSADNSName:  a.operatorDKIMKeys.RSASelectorName() + "._domainkey." + a.operatorDKIMDomain,
		EdDNSName:   a.operatorDKIMKeys.EdSelectorName() + "._domainkey." + a.operatorDKIMDomain,
		RSADNSValue: relay.SplitTXTRecord(a.operatorDKIMKeys.RSADNSRecord()),
		EdDNSValue:  a.operatorDKIMKeys.EdDNSRecord(),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := operatorDKIMTemplate.Execute(w, v); err != nil {
		log.Printf("admin.operator_dkim: render error=%v", err)
	}
}

// operatorDKIMTemplate renders a minimal copy-paste page for the operator.
// Using html/template keeps the dependency surface flat — no templ build
// step required for this single page. Styling borrows the dark pico.css
// theme the rest of the admin UI uses so the look is consistent when the
// operator jumps between /ui/ and /admin/operator/dkim.
var operatorDKIMTemplate = template.Must(template.New("operator-dkim").Parse(`<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Operator DKIM — comail</title>
<link rel="stylesheet" href="/ui/static/pico.min.css"/>
<style>
  body { padding: 1rem; }
  .record { margin: 1rem 0; padding: 1rem; border: 1px solid var(--pico-muted-border-color); border-radius: 6px; }
  .record h3 { margin-top: 0; }
  textarea { width: 100%; font-family: monospace; font-size: 0.85em; }
  code { word-break: break-all; }
  .kv { display: grid; grid-template-columns: 10em 1fr; gap: 0.3em 1em; margin-bottom: 0.75rem; }
</style>
</head>
<body>
<main class="container">
  <nav><a href="/ui/">&larr; Dashboard</a></nav>
  <h1>Operator DKIM</h1>
  <p>
    Every outbound relay message carries a second DKIM signature with
    <code>d={{.Domain}}</code> so FBL complaints (Gmail Postmaster Tools,
    Microsoft JMRP, Yahoo CFL) route to one pool-level registration instead
    of per-member registrations. The TXT records below must be published in
    DNS for <code>{{.Domain}}</code> — without them, the second signature
    will fail verification at receiving MTAs.
  </p>
  <div class="kv">
    <strong>Operator domain</strong><span><code>{{.Domain}}</code></span>
    <strong>Selector base</strong><span><code>{{.Selector}}</code></span>
  </div>

  <div class="record">
    <h3>RSA — {{.RSASelector}}</h3>
    <div class="kv">
      <strong>Name</strong><code>{{.RSADNSName}}</code>
      <strong>Type</strong><code>TXT</code>
    </div>
    <label>Value</label>
    <textarea readonly rows="4" onclick="this.select()">{{.RSADNSValue}}</textarea>
  </div>

  <div class="record">
    <h3>Ed25519 — {{.EdSelector}}</h3>
    <div class="kv">
      <strong>Name</strong><code>{{.EdDNSName}}</code>
      <strong>Type</strong><code>TXT</code>
    </div>
    <label>Value</label>
    <textarea readonly rows="2" onclick="this.select()">{{.EdDNSValue}}</textarea>
  </div>

  <article>
    <header><strong>Post-deploy checklist</strong></header>
    <ol>
      <li>Publish both TXT records above to DNS for <code>{{.Domain}}</code>.</li>
      <li>Register <code>comail</code> as a mailer with Gmail Postmaster Tools
          (<a href="https://postmaster.google.com/" target="_blank" rel="noopener">postmaster.google.com</a>).</li>
      <li>Register <code>{{.Domain}}</code> with Microsoft JMRP
          (<a href="https://sendersupport.olc.protection.outlook.com/snds/JMRP.aspx" target="_blank" rel="noopener">sendersupport.olc.protection.outlook.com</a>).</li>
      <li>Register <code>{{.Domain}}</code> with Yahoo CFL
          (<a href="https://senders.yahooinc.com/complaint-feedback-loop/" target="_blank" rel="noopener">senders.yahooinc.com</a>).</li>
      <li>Point FBL complaint reports at <code>fbl@atmospheremail.com</code>.</li>
    </ol>
  </article>
</main>
</body>
</html>`))
