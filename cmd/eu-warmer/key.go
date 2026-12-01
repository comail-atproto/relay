// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// loadDKIMKeyPKCS8 reads the warming RSA DKIM private key file and returns its
// PKCS#8 DER bytes, ready to hand to relay.WarmupSignerFromPKCS8 (which does the
// actual x509 parse — keeping all crypto parsing in internal/relay).
//
// Accepts the two shapes an operator is likely to drop in via sops:
//   - PEM (-----BEGIN PRIVATE KEY----- / RSA PRIVATE KEY), most common.
//   - raw base64-encoded PKCS#8 DER (one line, no PEM armor).
//
// A genuinely empty file is reported as a distinct sentinel so the caller can
// treat "key not seeded yet" as a clean no-op rather than a corrupt-key error.
func loadDKIMKeyPKCS8(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read DKIM key file: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, errEmptyKey
	}

	// PEM block, if present.
	if block, _ := pem.Decode(raw); block != nil {
		if len(block.Bytes) == 0 {
			return nil, fmt.Errorf("DKIM key: empty PEM block")
		}
		return block.Bytes, nil
	}

	// Otherwise treat the whole file as base64 PKCS#8 DER (whitespace tolerated).
	cleaned := strings.Join(strings.Fields(string(raw)), "")
	der, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("DKIM key: not PEM and not base64 DER: %w", err)
	}
	if len(der) == 0 {
		return nil, fmt.Errorf("DKIM key: decoded to zero bytes")
	}
	return der, nil
}

// errEmptyKey signals an empty (not corrupt) key file — the not-yet-seeded
// sops secret case, which must degrade to "send nothing", not an error exit.
var errEmptyKey = fmt.Errorf("DKIM key file is empty")
