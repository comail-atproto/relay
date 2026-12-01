// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// CertReloader serves TLS certificates from disk with mtime-based
// reload. Plug it into a *tls.Config via the GetCertificate callback;
// the underlying cert is automatically refreshed when ACME (or any
// other process) replaces the files on disk.
//
// Without this, every cert renewal forced a full relay restart via
// systemd's reloadServices hook — dropping in-flight SMTP/HTTP
// sessions and triggering a spool-reload race. The
// GetCertificate callback is invoked per TLS handshake, which is
// many orders of magnitude cheaper than a process restart.
//
// Concurrency: safe for concurrent handshakes. Cert reads are
// serialized via a mutex; the cached *tls.Certificate is shared
// across all callers.
type CertReloader struct {
	certPath string
	keyPath  string

	mu        sync.RWMutex
	cert      *tls.Certificate
	loadedAt  time.Time
	certMtime time.Time
	keyMtime  time.Time
}

// NewCertReloader builds a reloader for the given cert/key pair.
// Loads the cert immediately so callers can fail fast on bad paths.
// On a missing file (first deploy before ACME has minted a cert),
// returns a non-nil reloader with no cached cert; GetCertificate
// returns an error in that state. Callers can keep calling and the
// reloader picks up the cert as soon as it lands.
func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	r := &CertReloader{certPath: certPath, keyPath: keyPath}
	if err := r.reload(); err != nil {
		// Don't fail construction — first-boot ACME timing means the
		// file may not exist yet. Log and keep going; the next
		// GetCertificate invocation will retry.
		log.Printf("cert.reload.initial_load_failed: cert=%s key=%s error=%v",
			certPath, keyPath, err)
	}
	return r, nil
}

// GetCertificate is the tls.Config.GetCertificate callback. Returns
// the cached cert, reloading from disk first if the underlying file
// mtime has changed since the last read.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r.changed() {
		if err := r.reload(); err != nil {
			// Reload failed — fall back to the existing cached cert
			// rather than fail the handshake. ACME mid-renewal can
			// briefly leave the file inconsistent; surfacing that as
			// a TLS handshake failure would be worse than serving the
			// previous cert for one more poll cycle.
			log.Printf("cert.reload.error: %v (continuing with cached cert)", err)
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, fmt.Errorf("cert.reload: no certificate available (cert=%s key=%s)", r.certPath, r.keyPath)
	}
	return r.cert, nil
}

// changed reports whether either file's mtime has moved since the
// last successful reload. Read-locked so concurrent handshakes
// coalesce on a single mtime stat without serializing.
func (r *CertReloader) changed() bool {
	cs, cerr := os.Stat(r.certPath)
	ks, kerr := os.Stat(r.keyPath)
	if cerr != nil || kerr != nil {
		// File disappeared — pretend nothing changed; the existing
		// cached cert is still usable. A real disappearance gets
		// surfaced on the next reload attempt.
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return !cs.ModTime().Equal(r.certMtime) || !ks.ModTime().Equal(r.keyMtime)
}

// reload reads cert+key from disk and atomically swaps the cached
// *tls.Certificate. Holds the write lock briefly; returning an
// error leaves the previous cache untouched.
func (r *CertReloader) reload() error {
	cs, err := os.Stat(r.certPath)
	if err != nil {
		return fmt.Errorf("stat cert: %w", err)
	}
	ks, err := os.Stat(r.keyPath)
	if err != nil {
		return fmt.Errorf("stat key: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("load keypair: %w", err)
	}
	r.mu.Lock()
	r.cert = &cert
	r.loadedAt = time.Now()
	r.certMtime = cs.ModTime()
	r.keyMtime = ks.ModTime()
	r.mu.Unlock()
	log.Printf("cert.reload: loaded cert=%s key=%s mtime=%s",
		r.certPath, r.keyPath, cs.ModTime().Format(time.RFC3339))
	return nil
}

// LoadedAt returns the wall-clock time of the most recent successful
// reload. Used by metrics + the cert-age dashboard panel.
func (r *CertReloader) LoadedAt() time.Time {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loadedAt
}
