// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

func TestPDSClientRejectsLoopback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newPDSClient(2 * time.Second)
	response, err := client.Get(server.URL)
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, ssrfguard.ErrUnsafeAddress) {
		t.Fatalf("PDS client error = %v; want unsafe-address rejection", err)
	}
}
