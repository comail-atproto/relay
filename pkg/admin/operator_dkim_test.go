// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestOperatorDKIM_AuthRequired(t *testing.T) {
	api, _ := testAdminAPI(t)

	// Pre-registration: endpoint 404s when operator DKIM isn't attached.
	req := httptest.NewRequest("GET", "/admin/operator/dkim", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("before SetOperatorDKIM: status = %d, want 404", w.Code)
	}

	// Attach keys — now the endpoint is wired.
	keys, err := relay.GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}
	api.SetOperatorDKIM(keys, "atmos.email")

	// No auth → 401.
	req2 := httptest.NewRequest("GET", "/admin/operator/dkim", nil)
	w2 := httptest.NewRecorder()
	api.ServeHTTP(w2, req2)
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("no auth: status = %d, want 401", w2.Code)
	}

	// Wrong token → 401.
	req3 := httptest.NewRequest("GET", "/admin/operator/dkim", nil)
	req3.Header.Set("Authorization", "Bearer wrong-token")
	w3 := httptest.NewRecorder()
	api.ServeHTTP(w3, req3)
	if w3.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", w3.Code)
	}
}

func TestOperatorDKIM_RendersPublicRecords(t *testing.T) {
	api, _ := testAdminAPI(t)
	keys, err := relay.GenerateDKIMKeys("atmos20260417")
	if err != nil {
		t.Fatal(err)
	}
	api.SetOperatorDKIM(keys, "atmos.email")

	req := httptest.NewRequest("GET", "/admin/operator/dkim", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}

	body := w.Body.String()

	// DNS record names (not base64) — these don't get entity-escaped.
	for _, want := range []string{
		"atmos20260417r._domainkey.atmos.email",
		"atmos20260417e._domainkey.atmos.email",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered page missing %q", want)
		}
	}

	// DNS record values contain `+` and `=` chars which html/template
	// entity-encodes inside <textarea>. html.UnescapeString reverses that
	// so the assertion is stable across Go version entity changes.
	// The RSA record is split into quoted chunks (>255 chars, fix #1478);
	// the Ed25519 record is short and never split.
	unesc := html.UnescapeString(body)
	rsaWant := relay.SplitTXTRecord(keys.RSADNSRecord())
	if !strings.Contains(unesc, rsaWant) {
		t.Errorf("rendered page missing RSA DNS record (split form) %q", rsaWant)
	}
	if !strings.Contains(unesc, keys.EdDNSRecord()) {
		t.Errorf("rendered page missing Ed25519 DNS record %q", keys.EdDNSRecord())
	}

	// MUST NOT contain private-key material. RSA private keys in PKCS#8
	// PEM start with "MIIE" (ASN.1 prefix). The public DNS records start
	// with short base64 blobs, so an accidental leak of the private half
	// would explode the body length — a much larger base64 blob than
	// v=DKIM1 records.
	if strings.Contains(body, "RSA PRIVATE KEY") || strings.Contains(body, "PRIVATE KEY") {
		t.Error("rendered page contains private-key material")
	}
}

func TestOperatorDKIM_MethodNotAllowed(t *testing.T) {
	api, _ := testAdminAPI(t)
	keys, _ := relay.GenerateDKIMKeys("atmos20260417")
	api.SetOperatorDKIM(keys, "atmos.email")

	req := httptest.NewRequest("POST", "/admin/operator/dkim", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status = %d, want 405", w.Code)
	}
}

func TestOperatorDKIM_NilSafeNoopSetters(t *testing.T) {
	api, _ := testAdminAPI(t)
	// Both paths must be no-ops (no panic, no registration).
	api.SetOperatorDKIM(nil, "atmos.email")
	api.SetOperatorDKIM(&relay.DKIMKeys{}, "")

	req := httptest.NewRequest("GET", "/admin/operator/dkim", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 after no-op SetOperatorDKIM", w.Code)
	}
}
