// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/tls"
	"os"
	"strings"
	"testing"
	"time"
)

// TestSNICertReloader_DispatchesBySNI is the core invariant of
// chainlink #461: two reloaders mapped to two hostnames must each
// return their own cert when the matching SNI ServerName is supplied.
// Before SNICertReloader existed, the publicDomains path built a
// static map at startup; this test pins the new dispatcher path that
// also live-reloads from disk.
func TestSNICertReloader_DispatchesBySNI(t *testing.T) {
	dirA := t.TempDir()
	certA, keyA := writeTestCertPair(t, dirA, "host-a")
	rA, err := NewCertReloader(certA, keyA)
	if err != nil {
		t.Fatalf("NewCertReloader A: %v", err)
	}

	dirB := t.TempDir()
	certB, keyB := writeTestCertPair(t, dirB, "host-b")
	rB, err := NewCertReloader(certB, keyB)
	if err != nil {
		t.Fatalf("NewCertReloader B: %v", err)
	}

	s, err := NewSNICertReloader(map[string]*CertReloader{
		"a.example.com": rA,
		"b.example.com": rB,
	}, rA)
	if err != nil {
		t.Fatalf("NewSNICertReloader: %v", err)
	}

	gotA, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate A: %v", err)
	}
	if cn := commonNameOf(t, gotA); cn != "host-a" {
		t.Errorf("SNI a.example.com served CN=%q, want host-a", cn)
	}

	gotB, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example.com"})
	if err != nil {
		t.Fatalf("GetCertificate B: %v", err)
	}
	if cn := commonNameOf(t, gotB); cn != "host-b" {
		t.Errorf("SNI b.example.com served CN=%q, want host-b", cn)
	}
}

// TestSNICertReloader_CaseInsensitiveMatch confirms SNI matching is
// case-insensitive in both directions. Browsers can normalize hostnames
// to lowercase, but middleboxes and old clients sometimes preserve
// the user-typed case; serving the wrong cert on a capitalized SNI
// would be a regression.
func TestSNICertReloader_CaseInsensitiveMatch(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCertPair(t, dir, "primary")
	r, err := NewCertReloader(cert, key)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	s, err := NewSNICertReloader(map[string]*CertReloader{
		"Comail.AT": r, // mixed case input
	}, r)
	if err != nil {
		t.Fatalf("NewSNICertReloader: %v", err)
	}

	got, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "COMAIL.at"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "primary" {
		t.Errorf("case-mixed SNI served CN=%q, want primary", cn)
	}
}

// TestSNICertReloader_UnknownSNIFallsBack mirrors the pre-#461
// fallback behavior: an unknown SNI gets the fallback cert (and the
// client fails hostname verification on the client side, which is
// the right outcome). Returning an error here would surface as a
// TLS handshake failure at the TCP layer — noisier and less debuggable.
func TestSNICertReloader_UnknownSNIFallsBack(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCertPair(t, dir, "fallback")
	r, err := NewCertReloader(cert, key)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	s, err := NewSNICertReloader(map[string]*CertReloader{
		"known.example.com": r,
	}, r)
	if err != nil {
		t.Fatalf("NewSNICertReloader: %v", err)
	}

	got, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "unknown.example.com"})
	if err != nil {
		t.Fatalf("unknown SNI GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "fallback" {
		t.Errorf("unknown SNI served CN=%q, want fallback", cn)
	}

	// Empty SNI (some old clients) should also fall back rather than error.
	got, err = s.GetCertificate(&tls.ClientHelloInfo{ServerName: ""})
	if err != nil {
		t.Fatalf("empty SNI GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "fallback" {
		t.Errorf("empty SNI served CN=%q, want fallback", cn)
	}
}

// TestSNICertReloader_LiveReloadsPerHost is the meat of the bug fix.
// The dispatcher MUST pick up an on-disk cert rotation for the
// matching host without a process restart. This is what was broken
// for publicDomains before #461 — the static map was loaded once at
// startup and never refreshed. Each host's cert is rotated
// independently here to confirm one renewal doesn't disturb the other.
func TestSNICertReloader_LiveReloadsPerHost(t *testing.T) {
	dirA := t.TempDir()
	certA, keyA := writeTestCertPair(t, dirA, "a-v1")
	rA, err := NewCertReloader(certA, keyA)
	if err != nil {
		t.Fatalf("NewCertReloader A: %v", err)
	}

	dirB := t.TempDir()
	certB, keyB := writeTestCertPair(t, dirB, "b-v1")
	rB, err := NewCertReloader(certB, keyB)
	if err != nil {
		t.Fatalf("NewCertReloader B: %v", err)
	}

	s, err := NewSNICertReloader(map[string]*CertReloader{
		"a.example.com": rA,
		"b.example.com": rB,
	}, rA)
	if err != nil {
		t.Fatalf("NewSNICertReloader: %v", err)
	}

	// Pre-rotation: confirm baseline.
	first, _ := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"})
	if cn := commonNameOf(t, first); cn != "a-v1" {
		t.Fatalf("pre-rotate A CN=%q, want a-v1", cn)
	}

	// Sleep so mtime moves on filesystems with second-granularity stat
	// (older macOS, ext3). Matches the existing CertReloader rotation
	// test's strategy.
	time.Sleep(1100 * time.Millisecond)

	// Rotate ONLY host A — simulate ACME renewing one cert mid-cycle.
	newCertA, newKeyA := writeTestCertPair(t, dirA, "a-v2")
	if err := os.Rename(newCertA, certA); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newKeyA, keyA); err != nil {
		t.Fatal(err)
	}

	rotated, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.com"})
	if err != nil {
		t.Fatalf("post-rotate A GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, rotated); cn != "a-v2" {
		t.Errorf("post-rotate A CN=%q, want a-v2 (SNICertReloader didn't propagate renewal)", cn)
	}

	// Host B must NOT have changed.
	stillB, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example.com"})
	if err != nil {
		t.Fatalf("post-rotate B GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, stillB); cn != "b-v1" {
		t.Errorf("post-rotate B CN=%q, want b-v1 (A's rotation leaked into B)", cn)
	}
}

// TestSNICertReloader_RejectsEmptyMap pins the construction-time
// guardrail: a dispatcher with no per-host reloaders would never
// satisfy a handshake, so the constructor must fail loudly rather
// than return a half-built object that crashes mid-handshake.
func TestSNICertReloader_RejectsEmptyMap(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCertPair(t, dir, "x")
	r, err := NewCertReloader(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSNICertReloader(map[string]*CertReloader{}, r); err == nil {
		t.Fatal("expected error from empty byHost map")
	}
	if _, err := NewSNICertReloader(map[string]*CertReloader{"x": r}, nil); err == nil {
		t.Fatal("expected error from nil fallback")
	}
	if _, err := NewSNICertReloader(map[string]*CertReloader{"x": nil}, r); err == nil {
		t.Fatal("expected error from nil per-host reloader")
	}
}

// TestSNICertReloader_HostsReturnsLowercase confirms the diagnostic
// Hosts() accessor returns normalized lowercase entries — used at
// startup for the operator-visible log line confirming which domains
// are covered.
func TestSNICertReloader_HostsReturnsLowercase(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeTestCertPair(t, dir, "x")
	r, err := NewCertReloader(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSNICertReloader(map[string]*CertReloader{
		"Comail.AT":          r,
		"AtmosphereMail.com": r,
	}, r)
	if err != nil {
		t.Fatalf("NewSNICertReloader: %v", err)
	}
	hosts := s.Hosts()
	if len(hosts) != 2 {
		t.Fatalf("Hosts() returned %d entries, want 2: %v", len(hosts), hosts)
	}
	for _, h := range hosts {
		if h != strings.ToLower(h) {
			t.Errorf("Hosts() returned non-lowercase host %q", h)
		}
	}
}
