// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"github.com/comail-atproto/comail-relay/pkg/marque"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMarqueEnrollmentPreservesDirectoryFailure(t *testing.T) {
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer directory.Close()
	verifier := relayMarqueDomainVerifier{client: marque.NewClient(directory.Client(), directory.URL, time.Second)}
	registered, err := verifier.IsRegistered(t.Context(), "did:plc:member", "mail.example")
	if err == nil || registered {
		t.Fatalf("directory outage treated as ownership decision: registered=%v err=%v", registered, err)
	}
}
