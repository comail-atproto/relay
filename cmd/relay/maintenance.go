// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	_ "embed"
	"encoding/base64"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	assets "github.com/comail-atproto/comail-relay/web"
)

//go:embed maintenance.html
var maintenanceHTMLTemplate string

//go:embed maintenance-cammie.webp
var maintenanceMascot []byte

// MaintenanceGate returns the embedded 503 page while its marker file
// exists. It wraps the public site handler, leaving SMTP unaffected.
// Health and version requests still reach the underlying handler.
type MaintenanceGate struct {
	flagPath string
	next     http.Handler
	body     []byte
	statMu   sync.Mutex
}

// newMaintenanceGate renders the page and embeds its mascot once.
// The marker file can then toggle maintenance without restarting.
func newMaintenanceGate(flagPath string, next http.Handler) (*MaintenanceGate, error) {
	tmpl, err := template.New("maintenance").Parse(maintenanceHTMLTemplate)
	if err != nil {
		return nil, err
	}
	fontStyles, err := assets.StaticFiles.ReadFile("static/branding/fonts/fonts.css")
	if err != nil {
		return nil, err
	}
	fontCSS := string(fontStyles)
	// Maintenance cannot fetch its assets through the active gate.
	for _, name := range []string{"young-serif-regular.woff2", "atkinson-hyperlegible-regular.woff2", "atkinson-hyperlegible-bold.woff2", "atkinson-hyperlegible-italic.woff2", "atkinson-hyperlegible-bold-italic.woff2", "jetbrains-mono-variable.woff2"} {
		data, err := assets.StaticFiles.ReadFile("static/branding/fonts/" + name)
		if err != nil {
			return nil, err
		}
		fontCSS = strings.ReplaceAll(fontCSS, "./"+name, "data:font/woff2;base64,"+base64.StdEncoding.EncodeToString(data))
	}
	var rendered strings.Builder
	data := struct {
		MascotBase64 string
		Wordmark     template.HTML
		FontCSS      template.CSS
	}{
		MascotBase64: base64.StdEncoding.EncodeToString(maintenanceMascot),
		Wordmark:     template.HTML(assets.WordmarkSVG),
		FontCSS:      template.CSS(fontCSS),
	}
	if err := tmpl.Execute(&rendered, data); err != nil {
		return nil, err
	}
	return &MaintenanceGate{
		flagPath: flagPath,
		next:     next,
		body:     []byte(rendered.String()),
	}, nil
}

// active checks the marker on each request. Stat errors other than
// absence are logged but leave maintenance disabled.
func (g *MaintenanceGate) active() bool {
	g.statMu.Lock()
	defer g.statMu.Unlock()
	_, err := os.Stat(g.flagPath)
	if err == nil {
		return true
	}
	if !os.IsNotExist(err) {
		log.Printf("maintenance.stat_unexpected path=%s err=%v", g.flagPath, err)
	}
	return false
}

// ServeHTTP always passes health and version requests through,
// even while maintenance is active.
func (g *MaintenanceGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isMaintenanceWhitelisted(r.URL.Path) {
		g.next.ServeHTTP(w, r)
		return
	}
	if !g.active() {
		g.next.ServeHTTP(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// Retry-After is a backoff hint, not an estimate of when maintenance ends.
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(g.body)
}

// Only health and version paths bypass this gate.
func isMaintenanceWhitelisted(p string) bool {
	clean := filepath.ToSlash(p)
	if clean == "/healthz" || clean == "/version" {
		return true
	}
	return false
}
