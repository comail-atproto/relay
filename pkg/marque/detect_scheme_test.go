// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestResolvePDS_RejectsNonHTTPSEndpoint(t *testing.T) {
	cases := []struct {
		name     string
		endpoint string
	}{
		{"http", "http://evil.example"},
		{"file", "file:///etc/passwd"},
		{"gopher", "gopher://x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plc := newFakePLC(t)
			plc.docs["did:plc:nonhttps000000000000000000"] = tc.endpoint

			c := NewClient(http.DefaultClient, plc.server.URL, 2*time.Second)
			got, err := c.ResolvePDS(context.Background(), "did:plc:nonhttps000000000000000000")
			if err == nil {
				t.Fatalf("ResolvePDS(%q) returned nil error; want non-nil for non-https endpoint", tc.endpoint)
			}
			if got != "" {
				t.Errorf("ResolvePDS(%q) = %q, want empty string on rejection", tc.endpoint, got)
			}
		})
	}
}

func TestResolvePDS_AcceptsHTTPSEndpoint(t *testing.T) {
	plc := newFakePLC(t)
	plc.docs["did:plc:httpsok0000000000000000000"] = "https://pds.example.com/"

	c := NewClient(http.DefaultClient, plc.server.URL, 2*time.Second)
	got, err := c.ResolvePDS(context.Background(), "did:plc:httpsok0000000000000000000")
	if err != nil {
		t.Fatalf("ResolvePDS on valid https endpoint: unexpected error %v", err)
	}
	if got != "https://pds.example.com" {
		t.Errorf("ResolvePDS = %q, want %q (trailing slash trimmed)", got, "https://pds.example.com")
	}
}

func TestResolvePDS_RejectsEmptyHost(t *testing.T) {
	plc := newFakePLC(t)
	plc.docs["did:plc:emptyhost0000000000000000"] = "https:///path"

	c := NewClient(http.DefaultClient, plc.server.URL, 2*time.Second)
	got, err := c.ResolvePDS(context.Background(), "did:plc:emptyhost0000000000000000")
	if err == nil {
		t.Fatalf("ResolvePDS returned nil error; want non-nil for empty-host endpoint")
	}
	if got != "" {
		t.Errorf("ResolvePDS = %q, want empty string on rejection", got)
	}
}

func TestDetectMarqueDomain_NonHTTPSEndpointDegradesSilently(t *testing.T) {
	plc := newFakePLC(t)
	plc.docs["did:plc:nonhttpsdetect0000000000"] = "http://evil.example"

	c := NewClient(http.DefaultClient, plc.server.URL, 2*time.Second)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:nonhttpsdetect0000000000", "", "domain.example.com")
	if err != nil {
		t.Fatalf("DetectMarqueDomain must not error when ResolvePDS rejects a non-https endpoint; got %v", err)
	}
	if res.Detected {
		t.Errorf("Detected = true; want false (soft-failure on rejected endpoint)")
	}
}
