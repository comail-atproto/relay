// SPDX-License-Identifier: AGPL-3.0-or-later

// Package frontendroutes validates app-owned, single-segment public pages.
// The relay and web sidecar use the same rules before proxying or serving.
package frontendroutes

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/routes"
)

var pagePattern = regexp.MustCompile(`^/[a-z0-9][a-z0-9-]*$`)

// Contains fails closed for absent or malformed manifests. A new page can be
// listed by the public frontend release without changing the Go binary.
func Contains(root, requested string) bool {
	if root == "" || !pagePattern.MatchString(requested) || reserved(requested) {
		return false
	}
	file, err := os.Open(filepath.Join(root, "routes.json"))
	if err != nil {
		return false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil || len(data) > 64*1024 {
		return false
	}
	var manifest struct {
		Paths []string `json:"paths"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil || decoder.Decode(new(any)) != io.EOF || len(manifest.Paths) > 256 {
		return false
	}
	seen := map[string]bool{}
	for _, page := range manifest.Paths {
		if !pagePattern.MatchString(page) || reserved(page) || seen[page] {
			return false
		}
		seen[page] = true
		file := filepath.Join(root, strings.TrimPrefix(page, "/"), "index.html")
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return seen[requested]
}

func reserved(page string) bool {
	// Inventory includes the relay, sidecar, and application API routes.
	// Reserve a whole top-level segment if any registered path uses it.
	for _, pattern := range routes.AllPatterns() {
		segment := strings.SplitN(strings.TrimPrefix(pattern, "/"), "/", 2)[0]
		if segment != "" && page == "/"+segment {
			return true
		}
	}
	return false
}
