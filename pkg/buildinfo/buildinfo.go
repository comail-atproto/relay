// SPDX-License-Identifier: AGPL-3.0-or-later

// Package buildinfo reports the release version and, when available, the
// commit SHA and build time. Use the version to identify a release.
//
// Commit and BuildDate resolution order (most to least specific):
//
//  1. A valid COMAIL_RELEASE_IDENTITY captured at process startup.
//  2. The current Comin deployment record at /var/lib/comail-buildinfo/receipt.json.
//  3. Legacy COMAIL_COMMIT / COMAIL_BUILD_DATE environment values.
//  4. Linker-injected values.
//  5. Compile-time defaults below — "go run" in dev shows a clear
//     "0.0.0-dev" so dev builds never masquerade as a release.
//
// COMAIL_VERSION can override the version set at link time. Comin supplies
// the deployed commit and build time only.
package buildinfo

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
)

// Set at link time. Default values let dev `go run` work without flags.
var (
	Version   = "0.0.0-dev"
	Commit    = ""
	BuildDate = ""
	// Source provenance is linker-owned; runtime and Comin identities cannot replace it.
	SourceCommit = ""
	SourceNAR    = ""
)

func init() {
	loadEnvironment()
}

func loadEnvironment() {
	if v := strings.TrimSpace(os.Getenv("COMAIL_VERSION")); v != "" {
		Version = v
	}
	if v := strings.TrimSpace(os.Getenv("COMAIL_COMMIT")); v != "" {
		Commit = v
	}
	if v := strings.TrimSpace(os.Getenv("COMAIL_BUILD_DATE")); v != "" {
		BuildDate = v
	}
}

// Info is the JSON payload served at /version. Empty Commit/BuildDate
// (unset env, dev build) are omitempty so the response stays clean.
type Info struct {
	Service      string `json:"service"`
	Version      string `json:"version"`
	Commit       string `json:"commit,omitempty"`
	BuildDate    string `json:"build_date,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
	SourceNAR    string `json:"source_nar,omitempty"`
}

// Short returns "v<version> · <short-sha>" when a commit is known, or
// just "v<version>" otherwise. Used for log lines and footer chrome.
func Short() string {
	v := "v" + strings.TrimSpace(Version)
	c := EffectiveCommit()
	if c == "" {
		return v
	}
	if len(c) > 8 {
		c = c[:8]
	}
	return v + " · " + c
}

// Handler returns an http.HandlerFunc that serves the version manifest as
// JSON. The process takes its app release identity at startup. Without it,
// the handler can read the Comin deployment record after activation.
func Handler(service string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The console preview and docs are served from dedicated Comail
		// origins but share this public deployment manifest. Reflect only
		// those fixed origins so their static footers can show the version
		// that was actually promoted instead of the repository's retired
		// build-time VERSION value.
		w.Header().Set("Vary", "Origin")
		switch r.Header.Get("Origin") {
		case "https://build.comail.at", "https://docs.comail.at":
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if appReleaseIdentity != "" {
			w.Header().Set("X-Comail-App-Release", appReleaseIdentity)
		}
		if r.Method == http.MethodHead {
			return
		}
		commit, buildDate := EffectiveIdentity()
		payload := Info{
			Service:      service,
			Version:      strings.TrimSpace(Version),
			Commit:       commit,
			BuildDate:    buildDate,
			SourceCommit: SourceCommit,
			SourceNAR:    SourceNAR,
		}
		body, _ := json.Marshal(payload)
		_, _ = w.Write(body)
	}
}
