// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCertPair generates a self-signed cert pair into the given
// dir, returning the cert and key paths. CommonName is set to the
// supplied identifier so two successive calls produce visibly
// different certificates and the reload-on-mtime-change test can
// distinguish them after a refresh.
func writeTestCertPair(t *testing.T, dir, identifier string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{identifier}, CommonName: identifier},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, identifier+".crt")
	keyPath := filepath.Join(dir, identifier+".key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// commonNameOf parses the leaf cert from a tls.Certificate and
// returns its Subject Common Name. Used by tests to confirm the
// reloader served the new cert (different CN) rather than the
// cached old one.
func commonNameOf(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	if c == nil || len(c.Certificate) == 0 {
		t.Fatal("nil or empty certificate")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return leaf.Subject.CommonName
}

func TestCertReloader_LoadsOnConstruction(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir, "v1")

	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	got, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "v1" {
		t.Errorf("CommonName = %q, want v1", cn)
	}
}

// TestCertReloader_ReloadsOnMtimeChange is the core invariant of
// #216: rewriting the cert on disk causes the next handshake to
// serve the new cert, with no process restart.
func TestCertReloader_ReloadsOnMtimeChange(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir, "v1")
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	// First handshake: v1.
	got, _ := r.GetCertificate(nil)
	if cn := commonNameOf(t, got); cn != "v1" {
		t.Fatalf("first CN = %q, want v1", cn)
	}

	// Sleep briefly so mtime is observably different across
	// filesystems with second-granularity stat (older macOS, ext3).
	time.Sleep(1100 * time.Millisecond)

	// Rewrite cert+key with a new identifier.
	v2Cert, v2Key := writeTestCertPair(t, dir, "v2")
	// Move the v2 files into the v1 paths so the reloader sees the
	// SAME paths but DIFFERENT mtimes/contents — which is exactly
	// what ACME does when it renews in-place.
	if err := os.Rename(v2Cert, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(v2Key, keyPath); err != nil {
		t.Fatal(err)
	}

	got, err = r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("post-rotation GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "v2" {
		t.Errorf("post-rotation CN = %q, want v2 (reloader didn't pick up new file)", cn)
	}
}

// TestCertReloader_FallsBackOnReadError confirms that a transient
// rename-in-flight (where the cert file briefly disappears or is
// corrupted) doesn't fail the next TLS handshake — we keep serving
// the previously-cached cert.
func TestCertReloader_FallsBackOnReadError(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir, "v1")
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	// Prime the cache.
	if _, err := r.GetCertificate(nil); err != nil {
		t.Fatal(err)
	}

	// Corrupt the cert file mid-flight.
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(certPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	// GetCertificate should fall back to the cached v1 rather than
	// fail the handshake.
	got, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("expected fallback to cached cert, got err=%v", err)
	}
	if cn := commonNameOf(t, got); cn != "v1" {
		t.Errorf("fallback CN = %q, want v1", cn)
	}
}

// TestCertReloader_FirstBootMissingFile pins the first-deploy
// behavior: the cert may not exist yet (ACME hasn't minted it).
// NewCertReloader must not fail; GetCertificate returns an error
// the TLS layer can surface, and a later GetCertificate after the
// file lands picks it up.
func TestCertReloader_FirstBootMissingFile(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "missing.crt")
	keyPath := filepath.Join(dir, "missing.key")

	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader should not fail on missing files, got %v", err)
	}
	if _, err := r.GetCertificate(nil); err == nil {
		t.Fatal("expected error from GetCertificate when no cert exists")
	}

	// ACME mints the cert post-startup.
	cp, kp := writeTestCertPair(t, dir, "fresh")
	if err := os.Rename(cp, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(kp, keyPath); err != nil {
		t.Fatal(err)
	}

	got, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("post-mint GetCertificate: %v", err)
	}
	if cn := commonNameOf(t, got); cn != "fresh" {
		t.Errorf("CN = %q, want fresh", cn)
	}
}
