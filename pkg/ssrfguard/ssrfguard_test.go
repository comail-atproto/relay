// SPDX-License-Identifier: AGPL-3.0-or-later

package ssrfguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassifyUnsafeIP_Rejects(t *testing.T) {
	cases := []struct {
		name string
		ip   string
		want string // substring that must appear in the rejection reason
	}{
		{"ipv4 loopback", "127.0.0.1", "loopback"},
		{"ipv4 loopback /8 non-1", "127.255.255.254", "loopback"},
		{"ipv6 loopback", "::1", "loopback"},
		{"v6-mapped v4 loopback", "::ffff:127.0.0.1", "loopback"},

		{"rfc1918 10/8", "10.0.0.1", "RFC1918"},
		{"rfc1918 172.16/12 low", "172.16.0.1", "RFC1918"},
		{"rfc1918 172.16/12 high", "172.31.255.254", "RFC1918"},
		{"rfc1918 192.168/16", "192.168.1.1", "RFC1918"},
		{"ipv6 ula", "fc00::1", "RFC1918"},
		{"ipv6 ula fd", "fd00:1234::5", "RFC1918"},

		{"link-local v4", "169.254.0.5", "link-local"},
		{"hetzner cloud metadata", "169.254.169.254", "link-local"},
		{"link-local v6", "fe80::1", "link-local"},

		{"cgnat 100.64", "100.64.0.1", "CGNAT"},
		{"cgnat 100.127 boundary", "100.127.255.254", "CGNAT"},
		{"cgnat 100.96 mid-range", "100.96.42.7", "CGNAT"},

		{"multicast v4", "224.0.0.1", "multicast"},
		{"multicast v6", "ff02::1", "multicast"},

		{"unspecified v4", "0.0.0.0", "unspecified"},
		{"unspecified v6", "::", "unspecified"},

		{"broadcast", "255.255.255.255", "broadcast"},

		{"0.0.0.0/8", "0.1.2.3", "0.0.0.0/8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("net.ParseIP(%q) = nil", tc.ip)
			}
			got := ClassifyUnsafeIP(ip)
			if got == "" {
				t.Fatalf("ClassifyUnsafeIP(%s) = \"\" (allowed); want reject matching %q", tc.ip, tc.want)
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("ClassifyUnsafeIP(%s) = %q; want substring %q", tc.ip, got, tc.want)
			}
		})
	}
}

func TestClassifyUnsafeIP_Allows(t *testing.T) {
	cases := []struct {
		name string
		ip   string
	}{
		{"public ipv4 (cloudflare)", "1.1.1.1"},
		{"public ipv4 (google)", "8.8.8.8"},
		{"public ipv4 (example relay)", "203.0.113.77"},
		{"public ipv4 boundary high 99.x", "99.255.255.255"},
		{"public ipv4 boundary low 100.0", "100.0.0.1"},
		{"public ipv4 boundary 100.128", "100.128.0.1"},
		{"public ipv4 below rfc1918 9.x", "9.255.255.255"},
		{"public ipv4 between rfc1918", "172.15.255.255"},
		{"public ipv4 just above 172.31", "172.32.0.1"},
		{"public ipv6 google dns", "2001:4860:4860::8888"},
		{"public ipv6 cloudflare dns", "2606:4700:4700::1111"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("net.ParseIP(%q) = nil", tc.ip)
			}
			if reason := ClassifyUnsafeIP(ip); reason != "" {
				t.Errorf("ClassifyUnsafeIP(%s) rejected with %q; want allow (public)", tc.ip, reason)
			}
		})
	}
}

func TestDialControl_RejectsLocalhost(t *testing.T) {
	err := DialControl("tcp4", "127.0.0.1:443", nil)
	if err == nil {
		t.Fatal("DialControl(127.0.0.1:443) returned nil; want loopback rejection")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
	if !errors.Is(err, ErrUnsafeAddress) {
		t.Errorf("error does not wrap ErrUnsafeAddress: %v", err)
	}
}

func TestDialControl_RejectsHetznerMetadata(t *testing.T) {
	err := DialControl("tcp4", "169.254.169.254:80", nil)
	if err == nil {
		t.Fatal("DialControl(169.254.169.254:80) returned nil; want link-local rejection")
	}
	if !strings.Contains(err.Error(), "link-local") {
		t.Errorf("error = %v; want substring 'link-local'", err)
	}
}

func TestDialControl_RejectsTailscaleCGNAT(t *testing.T) {
	err := DialControl("tcp4", "100.96.42.7:443", nil)
	if err == nil {
		t.Fatal("DialControl(100.96.42.7:443) returned nil; want CGNAT rejection")
	}
	if !strings.Contains(err.Error(), "CGNAT") {
		t.Errorf("error = %v; want substring 'CGNAT'", err)
	}
}

func TestDialControl_AllowsPublicIP(t *testing.T) {
	if err := DialControl("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("DialControl(1.1.1.1:443) = %v; want nil (public IP)", err)
	}
}

func TestDialControl_RejectsMalformedAddress(t *testing.T) {
	err := DialControl("tcp4", "not-an-address", nil)
	if err == nil {
		t.Fatal("DialControl(not-an-address) returned nil; want malformed rejection")
	}
	if !errors.Is(err, ErrUnsafeAddress) {
		t.Errorf("error does not wrap ErrUnsafeAddress: %v", err)
	}
}

func TestNewClient_RefusesLoopbackHTTPGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewClient(2 * time.Second)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("guarded client returned %d for %s; want SSRF rejection", resp.StatusCode, srv.URL)
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error = %v; want substring 'loopback'", err)
	}
}
