// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"path/filepath"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// The host provisions this key before updating relay. Missing or invalid keys
// fail startup; the member HMAC key is never an operator fallback.
func loadOperatorSessionAuth(cfg *RelayConfig) (*sessions.Issuer, *sessions.Verifier, error) {
	path := cfg.OperatorSessionKeyFile
	if path == "" {
		path = "/run/secrets/operator_session_signing_key"
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, errors.New("operator signing key path must be absolute and clean")
	}
	return sessions.LoadEd25519KeyPair(path, sessions.OperatorTicketTTL)
}
