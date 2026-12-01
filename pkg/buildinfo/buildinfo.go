// SPDX-License-Identifier: AGPL-3.0-or-later

// Package buildinfo exposes the build's semantic version, commit SHA,
// and build timestamp.
//
// Commit and BuildDate resolution order (most to least specific):
//
//  1. A valid COMAIL_RELEASE_IDENTITY captured at process startup.
//  2. The live Comin receipt in /var/lib/comail-buildinfo/receipt.json.
//  3. Legacy COMAIL_COMMIT / COMAIL_BUILD_DATE environment values.
//  4. Linker-injected values.
//  5. Compile-time defaults below — "go run" in dev shows a clear
//     "0.0.0-dev" so dev builds never masquerade as a release.
//
// Version is independent: COMAIL_VERSION may override the linker-injected
// semantic version, but a deployment receipt never changes it.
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

// VersionOnly returns "v<version>" without the commit hash.
func VersionOnly() string {
	return "v" + strings.TrimSpace(Version)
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
// JSON. A Comin receipt can become visible after activation when the process
// has no app release identity; app release identity remains startup-fixed.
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
