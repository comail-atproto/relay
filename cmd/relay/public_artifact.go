// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"strings"
)

// buildPublicArtifactHandler serves only the prebuilt public marketing artifact. Account
// pages are redirected by buildAccountsSiteMux to the fixed Accounts origin; Relay no
// longer forwards browser routes to a separate frontend process.
func buildPublicArtifactHandler(cfg *RelayConfig) http.Handler {
	if cfg != nil && strings.TrimSpace(cfg.PublicFrontendDistDir) != "" {
		return http.FileServer(http.Dir(cfg.PublicFrontendDistDir))
	}
	return http.NotFoundHandler()
}
