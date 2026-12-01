// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// SNICertReloader dispatches TLS handshakes to a per-host CertReloader.
// Used by the public HTTPS listener which serves multiple Let's Encrypt
// certs (one per domain in PublicDomains) and must pick the right one
// based on ClientHelloInfo.ServerName.
//
// Each underlying CertReloader independently polls its cert file's
// mtime, so renewals on any single domain are picked up at the next
// handshake without a process restart. Before this type existed, the
// publicDomains path used a one-shot tls.LoadX509KeyPair + static map
// at startup, so an ACME renewal kept the relay serving the previous
// in-memory cert until the next systemd restart — the exact failure
// chainlink #461 closes.
//
// Concurrency: safe for concurrent handshakes. The reloader map is
// built at construction time and never mutated thereafter, so reads
// require no synchronization; each CertReloader handles its own
// internal locking for the cached cert.
type SNICertReloader struct {
	// byHost maps lowercase SNI hostnames to their reloader. Entries
	// are inserted at construction; nil reloaders are never stored.
	byHost map[string]*CertReloader

	// fallback is returned for SNI values that have no host-specific
	// reloader (or for clients that omit SNI entirely). The TLS stack
	// will fail hostname verification on the client side, which is
	// the right outcome — but returning *some* cert avoids leaking a
	// handshake error at the TCP layer. Always set to one of the
	// reloaders so that the cert is still live-reloaded.
	fallback *CertReloader
}

// NewSNICertReloader builds a dispatcher over the supplied per-host
// reloaders. The fallback reloader is used for unknown SNI hosts and
// must be non-nil — typically pick the first host's reloader so an
// unrecognized server name at least serves a valid cert that the
// client can reject on hostname verification.
//
// Returns an error if byHost is empty or fallback is nil; both
// conditions would otherwise produce a TLS config that can't satisfy
// any handshake.
func NewSNICertReloader(byHost map[string]*CertReloader, fallback *CertReloader) (*SNICertReloader, error) {
	if len(byHost) == 0 {
		return nil, fmt.Errorf("sni_cert_reload: no per-host reloaders supplied")
	}
	if fallback == nil {
		return nil, fmt.Errorf("sni_cert_reload: fallback reloader is required")
	}
	// Copy so the caller can't mutate our internal map after construction.
	// Lowercase keys defensively; the GetCertificate callback also
	// lowercases the incoming ServerName for case-insensitive match.
	m := make(map[string]*CertReloader, len(byHost))
	for h, r := range byHost {
		if r == nil {
			return nil, fmt.Errorf("sni_cert_reload: nil reloader for host %q", h)
		}
		m[strings.ToLower(h)] = r
	}
	return &SNICertReloader{byHost: m, fallback: fallback}, nil
}

// GetCertificate is the tls.Config.GetCertificate callback. Dispatches
// to the per-host reloader matching hello.ServerName (case-insensitive),
// or to the fallback if no host matches. Both paths return a live cert
// because each underlying CertReloader re-stats its file on demand.
func (s *SNICertReloader) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && hello.ServerName != "" {
		if r, ok := s.byHost[strings.ToLower(hello.ServerName)]; ok {
			return r.GetCertificate(hello)
		}
	}
	return s.fallback.GetCertificate(hello)
}

// Hosts returns the lowercase hostnames the dispatcher knows about.
// Used for startup logging so operators can confirm which domains are
// covered by live-reload. The returned slice is a fresh copy; callers
// are free to sort or mutate it.
func (s *SNICertReloader) Hosts() []string {
	out := make([]string, 0, len(s.byHost))
	for h := range s.byHost {
		out = append(out, h)
	}
	return out
}
