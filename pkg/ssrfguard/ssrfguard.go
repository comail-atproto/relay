// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ssrfguard blocks connections to private, loopback, link-local,
// CGNAT, multicast, broadcast and unspecified addresses. Its dialer checks
// the resolved IP immediately before connecting, avoiding the gap between
// a separate hostname lookup and the actual dial. Use the guarded client
// for requests to hosts selected by untrusted DIDs or service endpoints.
package ssrfguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// ErrUnsafeAddress identifies a blocked or malformed dial target. Wrapped
// errors include the address; callers should map them to 502 without
// revealing the address to users.
var ErrUnsafeAddress = errors.New("ssrf: target resolved to disallowed network")

// NewClient returns a pooled HTTP client for shared use. DialControl
// checks new connections; timeout applies to dials and requests. TLS uses
// system certificate trust and requires TLS 1.2 or newer.
//
// Reject list:
//
//	127.0.0.0/8, ::1                 — loopback
//	10.0.0.0/8, 172.16/12, 192.168/16 — RFC1918 private
//	169.254.0.0/16                   — link-local (incl. 169.254.169.254
//	                                   cloud metadata)
//	100.64.0.0/10                    — CGNAT (incl. Tailscale 100.x.y.z)
//	fe80::/10, fc00::/7              — IPv6 link-local + ULA
//	224.0.0.0/4, ff00::/8            — multicast
//	0.0.0.0, ::                      — unspecified
//	0.0.0.0/8                        — current-network
//	255.255.255.255                  — IPv4 broadcast
//
// IPv4-mapped IPv6 (::ffff:127.0.0.1) is rejected — ClassifyUnsafeIP
// unwraps to the v4 form before evaluating.
func NewClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   DialControl,
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          10,
			IdleConnTimeout:       30 * time.Second,
			DisableKeepAlives:     false,
			ForceAttemptHTTP2:     true,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// DialControl checks the resolved IP before the socket connects. Malformed
// addresses and non-IP hosts are rejected. The raw socket is untouched;
// custom HTTP transports can use this hook with their own TLS settings.
func DialControl(network, address string, fd syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: malformed address %q: %v", ErrUnsafeAddress, address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// Control should receive a resolved IP. Reject unexpected hostnames.
		return fmt.Errorf("%w: non-IP host %q at dial time", ErrUnsafeAddress, host)
	}
	if reason := ClassifyUnsafeIP(ip); reason != "" {
		return fmt.Errorf("%w: %s (%s)", ErrUnsafeAddress, ip, reason)
	}
	return nil
}

// ClassifyUnsafeIP returns a reason for a blocked address and an empty
// string when no blocked range matches. It normalizes IPv4-mapped IPv6
// before classification.
func ClassifyUnsafeIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}

	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsUnspecified() {
		return "unspecified (0.0.0.0 / ::)"
	}
	if ip.IsMulticast() {
		return "multicast"
	}
	if ip.IsLinkLocalUnicast() {
		// Covers 169.254.0.0/16 (incl. 169.254.169.254 cloud metadata)
		// and IPv6 fe80::/10.
		return "link-local (includes cloud metadata)"
	}
	if ip.IsPrivate() {
		// RFC1918: 10/8, 172.16/12, 192.168/16. RFC4193 IPv6 ULA fc00::/7.
		return "RFC1918 / IPv6 ULA private"
	}
	// IsPrivate excludes RFC 6598 CGNAT, including Tailscale addresses.
	if len(ip) == 4 && ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
		return "CGNAT 100.64.0.0/10 (Tailscale)"
	}
	// IPv4 broadcast.
	if ip.Equal(net.IPv4bcast) {
		return "IPv4 broadcast"
	}
	// IPv4 0.0.0.0/8 — current-network. IsUnspecified only catches
	// exact 0.0.0.0; the /8 prefix is also unroutable.
	if len(ip) == 4 && ip[0] == 0 {
		return "0.0.0.0/8 current-network"
	}
	return ""
}
