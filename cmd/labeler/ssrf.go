// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// newPDSClient uses the shared SSRF guard for untrusted PDS endpoints.
func newPDSClient(timeout time.Duration) *http.Client {
	return ssrfguard.NewClient(timeout)
}
