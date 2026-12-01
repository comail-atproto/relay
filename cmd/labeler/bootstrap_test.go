// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/store"
)

func TestResolvePDS(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/did:plc:aaaaaaaaaaaaaaaaarhe6zhf" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"id": "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
			"service": []map[string]string{
				{
					"id":              "#atproto_pds",
					"type":            "AtprotoPersonalDataServer",
					"serviceEndpoint": "https://pds.example.com",
				},
			},
		})
	}))
	defer plc.Close()

	ctx := context.Background()
	client := plc.Client()

	pds, err := resolvePDS(ctx, client, plc.URL, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatalf("resolvePDS: %v", err)
	}
	if pds != "https://pds.example.com" {
		t.Errorf("pds = %q, want https://pds.example.com", pds)
	}
}

func TestResolvePDSNoPDSService(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"id":      "did:plc:aaaaaaaaaaaaaaaaarhe6zhf",
			"service": []map[string]string{},
		})
	}))
	defer plc.Close()

	ctx := context.Background()
	_, err := resolvePDS(ctx, plc.Client(), plc.URL, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err == nil {
		t.Fatal("expected error for DID with no PDS service")
	}
}

func TestResolvePDS404(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer plc.Close()

	ctx := context.Background()
	_, err := resolvePDS(ctx, plc.Client(), plc.URL, "did:plc:aaaaaaaaaaaaaaaaczyfxtrk")
	if err == nil {
		t.Fatal("expected error for unknown DID")
	}
}

func TestFetchAttestations(t *testing.T) {
	pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/xrpc/com.atproto.repo.listRecords" {
			http.NotFound(w, r)
			return
		}
		repo := r.URL.Query().Get("repo")
		collection := r.URL.Query().Get("collection")
		if repo != "did:plc:aaaaaaaaaaaaaaaaarhe6zhf" || collection != "email.atmos.attestation" {
			http.Error(w, "bad params", http.StatusBadRequest)
			return
		}

		json.NewEncoder(w).Encode(map[string]any{
			"records": []map[string]any{
				{
					"uri": "at://did:plc:aaaaaaaaaaaaaaaaarhe6zhf/email.atmos.attestation/3minjnprupb2q",
					"cid": "bafyreiabc123",
					"value": map[string]any{
						"$type":         "email.atmos.attestation",
						"domain":        "example.com",
						"dkimSelectors": []string{"protonmail", "protonmail2"},
						"relayMember":   false,
						"createdAt":     "2026-04-04T00:00:00Z",
					},
				},
				{
					"uri": "at://did:plc:aaaaaaaaaaaaaaaaarhe6zhf/email.atmos.attestation/3minjnprupb2r",
					"cid": "bafyreiabc456",
					"value": map[string]any{
						"$type":         "email.atmos.attestation",
						"domain":        "other.org",
						"dkimSelectors": []string{"default"},
						"relayMember":   true,
						"createdAt":     "2026-04-05T00:00:00Z",
					},
				},
			},
		})
	}))
	defer pds.Close()

	ctx := context.Background()
	atts, err := fetchAttestations(ctx, pds.Client(), pds.URL, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatalf("fetchAttestations: %v", err)
	}
	if len(atts) != 2 {
		t.Fatalf("got %d attestations, want 2", len(atts))
	}

	// First record
	if atts[0].DID != "did:plc:aaaaaaaaaaaaaaaaarhe6zhf" {
		t.Errorf("att[0].DID = %q", atts[0].DID)
	}
	if atts[0].Domain != "example.com" {
		t.Errorf("att[0].Domain = %q, want example.com", atts[0].Domain)
	}
	if atts[0].RKey != "3minjnprupb2q" {
		t.Errorf("att[0].RKey = %q, want 3minjnprupb2q", atts[0].RKey)
	}
	if len(atts[0].DKIMSelectors) != 2 {
		t.Errorf("att[0].DKIMSelectors = %v, want 2 selectors", atts[0].DKIMSelectors)
	}
	if atts[0].Operation != "create" {
		t.Errorf("att[0].Operation = %q, want create", atts[0].Operation)
	}
	if atts[0].RelayMember {
		t.Error("att[0].RelayMember should be false")
	}

	// Second record
	if atts[1].Domain != "other.org" {
		t.Errorf("att[1].Domain = %q, want other.org", atts[1].Domain)
	}
	if !atts[1].RelayMember {
		t.Error("att[1].RelayMember should be true")
	}
}

func TestFetchAttestationsEmpty(t *testing.T) {
	pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"records": []any{},
		})
	}))
	defer pds.Close()

	ctx := context.Background()
	atts, err := fetchAttestations(ctx, pds.Client(), pds.URL, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatalf("fetchAttestations: %v", err)
	}
	if len(atts) != 0 {
		t.Errorf("got %d attestations, want 0", len(atts))
	}
}

func TestFetchAttestationsSkipsMalformed(t *testing.T) {
	pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"records": []map[string]any{
				{
					"uri":   "at://did:plc:aaaaaaaaaaaaaaaaarhe6zhf/email.atmos.attestation/good",
					"cid":   "bafyreiabc123",
					"value": map[string]any{"domain": "good.com", "dkimSelectors": []string{"s1"}, "createdAt": "2026-04-04T00:00:00Z"},
				},
				{
					"uri":   "at://did:plc:aaaaaaaaaaaaaaaaarhe6zhf/email.atmos.attestation/bad",
					"cid":   "bafyreiabc456",
					"value": "not-a-json-object", // malformed
				},
			},
		})
	}))
	defer pds.Close()

	ctx := context.Background()
	atts, err := fetchAttestations(ctx, pds.Client(), pds.URL, "did:plc:aaaaaaaaaaaaaaaaarhe6zhf")
	if err != nil {
		t.Fatalf("fetchAttestations: %v", err)
	}
	if len(atts) != 1 {
		t.Fatalf("got %d attestations, want 1 (malformed skipped)", len(atts))
	}
	if atts[0].Domain != "good.com" {
		t.Errorf("att[0].Domain = %q, want good.com", atts[0].Domain)
	}
}

func TestExtractRKey(t *testing.T) {
	tests := []struct {
		uri  string
		want string
	}{
		{"at://did:plc:abc/email.atmos.attestation/3minjnprupb2q", "3minjnprupb2q"},
		{"at://did:plc:abc/email.atmos.attestation/rkey123", "rkey123"},
		{"", ""},
	}
	for _, tt := range tests {
		got := extractRKey(tt.uri)
		if got != tt.want {
			t.Errorf("extractRKey(%q) = %q, want %q", tt.uri, got, tt.want)
		}
	}
}

func TestValidatePDSURL(t *testing.T) {
	tests := []struct {
		url     string
		wantErr bool
	}{
		{"https://pds.example.com", false},
		{"https://bsky.social", false},
		{"http://pds.example.com", true}, // not HTTPS
		{"http://localhost:8081", true},  // not HTTPS
		{"http://192.0.2.1:4646", true},  // not HTTPS (RFC 5737 TEST-NET)
		{"ftp://pds.example.com", true},  // wrong scheme
		{"", true},                       // empty
		{"://no-scheme", true},           // malformed
	}
	for _, tt := range tests {
		err := validatePDSURL(tt.url)
		if (err != nil) != tt.wantErr {
			t.Errorf("validatePDSURL(%q) err=%v, wantErr=%v", tt.url, err, tt.wantErr)
		}
	}
}

// newTestBootstrapper creates a bootstrapper pointing at mock PLC+PDS servers.
// Returns the bootstrapper and cleanup function.
func newTestBootstrapper(t *testing.T, adminToken string, handler func(jetstream.ReceivedAttestation) error) (*bootstrapper, *httptest.Server) {
	t.Helper()

	// Mock PDS
	pds := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"records": []map[string]any{
				{
					"uri": "at://did:plc:aaaaaaaaaaaaaaaaarhe6zhf/email.atmos.attestation/rk1",
					"cid": "bafyreiabc123",
					"value": map[string]any{
						"domain":        "test.com",
						"dkimSelectors": []string{"s1"},
						"createdAt":     "2026-04-04T00:00:00Z",
					},
				},
			},
		})
	}))
	t.Cleanup(pds.Close)

	// Mock PLC directory that points to our TLS PDS
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"service": []map[string]string{
				{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds.URL},
			},
		})
	}))
	t.Cleanup(plc.Close)

	st, err := store.New(":memory:")
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	b := &bootstrapper{
		client:    pds.Client(), // TLS client that trusts the test CA
		pdsClient: pds.Client(), // tests dial localhost — share the trust;
		// the SSRF guard is exercised in ssrf_test.go (loopback IPs would
		// be rejected by a production newPDSClient, but here we WANT to
		// reach the httptest server, so we bypass it. This is a test
		// affordance; production constructs via newPDSClient).
		plcURL:     plc.URL,
		adminToken: adminToken,
		store:      st,
		onAtt:      handler,
	}
	return b, pds
}

func TestBootstrapHandlerIntegration(t *testing.T) {
	var received []jetstream.ReceivedAttestation
	b, _ := newTestBootstrapper(t, "", func(att jetstream.ReceivedAttestation) error {
		received = append(received, att)
		return nil
	})

	req := httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	if len(received) != 1 {
		t.Fatalf("handler received %d attestations, want 1", len(received))
	}
	if received[0].Domain != "test.com" {
		t.Errorf("received domain = %q, want test.com", received[0].Domain)
	}

	var resp bootstrapResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Processed != 1 {
		t.Errorf("response.processed = %d, want 1", resp.Processed)
	}
}

func TestBootstrapHandlerMissingDID(t *testing.T) {
	b := &bootstrapper{client: http.DefaultClient, pdsClient: http.DefaultClient, plcURL: "http://localhost"}

	req := httptest.NewRequest("POST", "/admin/bootstrap", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestBootstrapHandlerWrongMethod(t *testing.T) {
	b := &bootstrapper{client: http.DefaultClient, pdsClient: http.DefaultClient, plcURL: "http://localhost"}

	req := httptest.NewRequest("GET", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", w.Code)
	}
}

func TestBootstrapHandlerAuthRequired(t *testing.T) {
	b, _ := newTestBootstrapper(t, "secret-token-123", func(att jetstream.ReceivedAttestation) error {
		return nil
	})

	// No token → 401
	req := httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", w.Code)
	}

	// Wrong token → 401
	req = httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	w = httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", w.Code)
	}

	// Correct token → 200
	req = httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	req.Header.Set("Authorization", "Bearer secret-token-123")
	w = httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("correct token: status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
}

func TestBootstrapHandlerRateLimit(t *testing.T) {
	b, _ := newTestBootstrapper(t, "", func(att jetstream.ReceivedAttestation) error {
		return nil
	})

	// First call succeeds
	req := httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("first call: status = %d, want 200", w.Code)
	}

	// Second call to same DID within cooldown → 429
	req = httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w = httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("repeat call: status = %d, want 429", w.Code)
	}

	// Different DID should still work
	req = httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaat37peic", nil)
	w = httptest.NewRecorder()
	b.ServeHTTP(w, req)
	// May fail on PLC resolve since the mock only has one DID, but should NOT be 429
	if w.Code == http.StatusTooManyRequests {
		t.Error("different DID should not be rate limited")
	}
}

func TestBootstrapHandlerSSRFBlocksHTTP(t *testing.T) {
	// PLC that returns a plain HTTP (not HTTPS) PDS endpoint
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"service": []map[string]string{
				{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "http://192.0.2.1:4646"},
			},
		})
	}))
	defer plc.Close()

	b := &bootstrapper{
		client:    http.DefaultClient,
		pdsClient: http.DefaultClient,
		plcURL:    plc.URL,
		onAtt:     func(att jetstream.ReceivedAttestation) error { return nil },
	}

	req := httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Errorf("SSRF HTTP: status = %d, want 502", w.Code)
	}
}

func TestBootstrapErrorsDoNotLeakInternals(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"service": []map[string]string{
				{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://unreachable.invalid"},
			},
		})
	}))
	defer plc.Close()

	b := &bootstrapper{
		client:    http.DefaultClient,
		pdsClient: http.DefaultClient,
		plcURL:    plc.URL,
		onAtt:     func(att jetstream.ReceivedAttestation) error { return nil },
	}

	req := httptest.NewRequest("POST", "/admin/bootstrap?did=did:plc:aaaaaaaaaaaaaaaaarhe6zhf", nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	body := w.Body.String()
	// Error response should NOT contain the internal PDS URL
	if strings.Contains(body, "unreachable.invalid") {
		t.Errorf("error response leaks PDS URL: %s", body)
	}
	// Should give a generic error
	if !strings.Contains(body, "failed to fetch attestations from PDS") {
		t.Errorf("expected generic error message, got: %s", body)
	}
}
