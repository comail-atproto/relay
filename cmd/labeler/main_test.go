// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/scheduler"
	"github.com/comail-atproto/comail-relay/internal/server"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/config"
	"github.com/comail-atproto/comail-relay/pkg/dns"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
)

// Startup calls RequireAdminToken before mounting admin routes. Empty or
// whitespace tokens must fail so these routes cannot serve without authentication.
func TestLabelerFailsClosedWithoutAdminToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"unset token refuses to start", "", true},
		{"whitespace token refuses to start", "   \t", true},
		{"configured token starts", "real-admin-token", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{AdminToken: tc.token}
			err := cfg.RequireAdminToken()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("RequireAdminToken(%q) = nil, want refuse-to-start error", tc.token)
				}
				if !errors.Is(err, config.ErrNoAdminToken) {
					t.Errorf("RequireAdminToken(%q) = %v, want ErrNoAdminToken", tc.token, err)
				}
				return
			}
			if err != nil {
				t.Errorf("RequireAdminToken(%q) = %v, want nil", tc.token, err)
			}
		})
	}
}

// Integration test: full pipeline from attestation event to queryable label.
func TestEndToEnd(t *testing.T) {
	ctx := context.Background()

	// Set up store (use temp file, not :memory:, because database/sql
	// connection pooling gives each connection its own :memory: DB)
	dbPath := t.TempDir() + "/test.sqlite"
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Set up signer
	keyPath := t.TempDir() + "/signing.key"
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Mock DNS: all checks pass
	dnsVerifier := &passDNS{}
	domainVerifier := &passDomain{method: "handle"}

	mgr := label.NewManager(signer, st, dnsVerifier, domainVerifier)

	// -- Simulate Jetstream attestation create --

	att := jetstream.ReceivedAttestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaa7bslf3ti",
		RKey:          "operator1.com",
		Domain:        "operator1.com",
		DKIMSelectors: []string{"default", "mail"},
		RelayMember:   true,
		CreatedAt:     "2026-03-31T00:00:00Z",
		Operation:     "create",
		TimeUS:        1000,
	}

	if err := handleAttestation(ctx, st, mgr, att); err != nil {
		t.Fatalf("handleAttestation: %v", err)
	}

	// Verify attestation stored
	stored, err := st.GetAttestation(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti", "operator1.com")
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil {
		t.Fatal("attestation not stored")
	}
	if !stored.Verified {
		t.Error("attestation should be verified")
	}

	// Verify labels created
	labels, err := st.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("got %d active labels, want 2", len(labels))
	}

	vals := map[string]bool{}
	for _, l := range labels {
		vals[l.Val] = true
		if l.Src != signer.DID() {
			t.Errorf("label src = %q, want %q", l.Src, signer.DID())
		}
	}
	if !vals["verified-mail-operator"] {
		t.Error("missing verified-mail-operator label")
	}
	if !vals["relay-member"] {
		t.Error("missing relay-member label")
	}

	// -- Query via XRPC server --

	srv := server.New(st, signer.DID())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/xrpc/com.atproto.label.queryLabels?uriPatterns=did:plc:aaaaaaaaaaaaaaaa7bslf3ti")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var qr struct {
		Labels []struct {
			Src string `json:"src"`
			URI string `json:"uri"`
			Val string `json:"val"`
			Ver int64  `json:"ver"`
		} `json:"labels"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&qr); err != nil {
		t.Fatal(err)
	}
	if len(qr.Labels) != 2 {
		t.Fatalf("queryLabels returned %d, want 2", len(qr.Labels))
	}

	// -- Subscribe via WebSocket --

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/xrpc/com.atproto.label.subscribeLabels?cursor=0"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for i := 0; i < 2; i++ {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("subscribe read %d: %v", i, err)
		}
	}

	// -- Simulate attestation delete --

	delAtt := jetstream.ReceivedAttestation{
		DID:       "did:plc:aaaaaaaaaaaaaaaa7bslf3ti",
		RKey:      "operator1.com",
		Operation: "delete",
		TimeUS:    2000,
	}
	if err := handleAttestation(ctx, st, mgr, delAtt); err != nil {
		t.Fatal(err)
	}

	// Labels should be negated
	labels, err = st.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels after delete, want 0", len(labels))
	}

	// Attestation should be deleted
	stored, err = st.GetAttestation(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti", "operator1.com")
	if err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		t.Error("attestation should be deleted")
	}

	// -- Simulate attestation update (add relay membership) --

	updateAtt := jetstream.ReceivedAttestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaa7bslf3ti",
		RKey:          "operator1.com",
		Domain:        "operator1.com",
		DKIMSelectors: []string{"default", "mail"},
		RelayMember:   true,
		CreatedAt:     "2026-03-31T00:00:00Z",
		Operation:     "update",
		TimeUS:        1500,
	}
	if err := handleAttestation(ctx, st, mgr, updateAtt); err != nil {
		t.Fatalf("handleAttestation (update): %v", err)
	}

	// Verify attestation updated (relay_member should now be true)
	stored, err = st.GetAttestation(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti", "operator1.com")
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil {
		t.Fatal("attestation not stored after update")
	}
	if !stored.RelayMember {
		t.Error("attestation should have relayMember=true after update")
	}

	// Should now have 2 labels (verified-mail-operator + relay-member)
	labels, err = st.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaa7bslf3ti")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("got %d active labels after update, want 2", len(labels))
	}

	// -- Test re-verification scheduler --

	att2 := jetstream.ReceivedAttestation{
		DID:           "did:plc:aaaaaaaaaaaaaaaa4essdekb",
		RKey:          "operator2.com",
		Domain:        "operator2.com",
		DKIMSelectors: []string{"sel1"},
		Operation:     "create",
		TimeUS:        3000,
	}
	if err := handleAttestation(ctx, st, mgr, att2); err != nil {
		t.Fatal(err)
	}

	sched := scheduler.New(mgr, st, time.Hour)
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}

	labels, err = st.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaa4essdekb")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Errorf("got %d labels for operator2 after reverify, want 1", len(labels))
	}
}

func TestPLCHandleResolver(t *testing.T) {
	// Mock PLC directory server
	plcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/did:plc:found":
			json.NewEncoder(w).Encode(map[string]any{
				"alsoKnownAs": []string{"at://alice.example.com"},
			})
		case "/did:plc:nohandle":
			json.NewEncoder(w).Encode(map[string]any{
				"alsoKnownAs": []string{"https://not-at-proto.example.com"},
			})
		case "/did:plc:empty":
			json.NewEncoder(w).Encode(map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer plcServer.Close()

	// Override the PLC URL by creating a resolver with a custom client
	// that rewrites the host
	resolver := &plcHandleResolver{client: plcServer.Client()}

	ctx := context.Background()

	// Test: found handle
	// We need to call the actual resolver but point it at our mock.
	// Since plcHandleResolver hardcodes plc.directory, we'll test the
	// response parsing logic directly with a transport override.
	transport := &rewriteTransport{base: plcServer.Client().Transport, target: plcServer.URL}
	resolver.client = &http.Client{Transport: transport, Timeout: 5 * time.Second}

	handle, err := resolver.ResolveHandle(ctx, "did:plc:found")
	if err != nil {
		t.Fatal(err)
	}
	if handle != "alice.example.com" {
		t.Errorf("handle = %q, want alice.example.com", handle)
	}

	// Test: no at:// handle
	handle, err = resolver.ResolveHandle(ctx, "did:plc:nohandle")
	if err != nil {
		t.Fatal(err)
	}
	if handle != "" {
		t.Errorf("handle = %q, want empty (no at:// entry)", handle)
	}

	// Test: empty alsoKnownAs
	handle, err = resolver.ResolveHandle(ctx, "did:plc:empty")
	if err != nil {
		t.Fatal(err)
	}
	if handle != "" {
		t.Errorf("handle = %q, want empty", handle)
	}

	// Test: 404 returns error
	_, err = resolver.ResolveHandle(ctx, "did:plc:unknown")
	if err == nil {
		t.Error("expected error for 404 DID")
	}
}

// rewriteTransport redirects HTTPS requests to our local test server.
type rewriteTransport struct {
	base   http.RoundTripper
	target string
}

func (t *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "http"
	req.URL.Host = strings.TrimPrefix(t.target, "http://")
	if t.base != nil {
		return t.base.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}

// -- Test mocks --

type passDNS struct{ before func(domain string) }

func (p *passDNS) Verify(ctx context.Context, domain string, selectors []string) dns.Result {
	if p.before != nil {
		p.before(domain)
	}
	return dns.Result{MX: true, SPF: true, DKIM: true, DMARC: true}
}

type passDomain struct{ method string }

func (p *passDomain) Verify(ctx context.Context, did, domain string) (bool, string, error) {
	return true, p.method, nil
}

func (p *passDomain) AtprotoConflict(ctx context.Context, did, domain string) (string, bool) {
	return "", false
}

func TestRevokeEndpoint_NegatesLabelsAndDeletesAttestations(t *testing.T) {
	ctx := context.Background()

	dbPath := t.TempDir() + "/revoke.sqlite"
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	keyPath := t.TempDir() + "/signing.key"
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	mgr := label.NewManager(signer, st, &passDNS{}, &passDomain{method: "handle"})

	const did = "did:plc:aaaaaaaaaaaaaaaayrhlgdoj"
	att := jetstream.ReceivedAttestation{
		DID:           did,
		RKey:          "revoke-test.example",
		Domain:        "revoke-test.example",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     "2026-05-11T00:00:00Z",
		Operation:     "create",
		TimeUS:        1000,
	}
	if err := handleAttestation(ctx, st, mgr, att); err != nil {
		t.Fatalf("seed handleAttestation: %v", err)
	}
	labels, err := st.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("seed: expected 2 active labels, got %d", len(labels))
	}

	rv := &revoker{store: st, manager: mgr, adminToken: "test-token"}

	// 401 missing auth
	req := httptest.NewRequest(http.MethodPost, "/admin/revoke?did="+did, nil)
	w := httptest.NewRecorder()
	rv.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauth: got status=%d, want 401", w.Code)
	}

	// 405 wrong method
	req = httptest.NewRequest(http.MethodGet, "/admin/revoke?did="+did, nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w = httptest.NewRecorder()
	rv.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: got status=%d, want 405", w.Code)
	}

	// 400 malformed did
	req = httptest.NewRequest(http.MethodPost, "/admin/revoke?did=not-a-did", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w = httptest.NewRecorder()
	rv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("malformed did: got status=%d, want 400", w.Code)
	}

	// 200 happy path
	req = httptest.NewRequest(http.MethodPost, "/admin/revoke?did="+did+"&reason=test_delete", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w = httptest.NewRecorder()
	rv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("happy: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp revokeResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.DID != did || resp.Reason != "test_delete" {
		t.Errorf("response: %+v", resp)
	}
	if resp.AttestationsDeleted != 1 {
		t.Errorf("attestations_deleted = %d, want 1", resp.AttestationsDeleted)
	}

	// Labels negated.
	labels, err = st.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("post-revoke: got %d active labels, want 0", len(labels))
	}

	// Attestations gone.
	atts, err := st.GetAttestationsForDID(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 0 {
		t.Errorf("post-revoke: got %d attestations, want 0", len(atts))
	}

	// Reverify scheduler does NOT re-issue.
	sched := scheduler.New(mgr, st, time.Hour)
	if err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	labels, _ = st.GetActiveLabelsForDID(ctx, did)
	if len(labels) != 0 {
		t.Errorf("post-revoke + reverify: got %d active labels, want 0", len(labels))
	}
}

// Deleting attestations before negating labels prevents a concurrent reverify
// sweep from reading stale rows and re-issuing labels.
func TestRevokeEndpoint_AttestationDeletionClosesReverifyRace(t *testing.T) {
	ctx := context.Background()

	seed := func(t *testing.T) (*store.Store, *label.Manager) {
		t.Helper()
		dbPath := t.TempDir() + "/revoke-race.sqlite"
		st, err := store.New(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		keyPath := t.TempDir() + "/signing.key"
		if err := label.GenerateKey(keyPath); err != nil {
			t.Fatal(err)
		}
		signer, err := label.NewSigner(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		mgr := label.NewManager(signer, st, &passDNS{}, &passDomain{method: "handle"})
		att := jetstream.ReceivedAttestation{
			DID:           "did:plc:aaaaaaaaaaaaaaaazg47fa3e",
			RKey:          "race-test.example",
			Domain:        "race-test.example",
			DKIMSelectors: []string{"default"},
			RelayMember:   true,
			CreatedAt:     "2026-05-11T00:00:00Z",
			Operation:     "create",
			TimeUS:        1000,
		}
		if err := handleAttestation(ctx, st, mgr, att); err != nil {
			t.Fatalf("seed: %v", err)
		}
		labels, _ := st.GetActiveLabelsForDID(ctx, "did:plc:aaaaaaaaaaaaaaaazg47fa3e")
		if len(labels) != 2 {
			t.Fatalf("seed: expected 2 active labels, got %d", len(labels))
		}
		return st, mgr
	}

	const did = "did:plc:aaaaaaaaaaaaaaaazg47fa3e"

	t.Run("old_order_negate_first_allows_reissue", func(t *testing.T) {
		st, mgr := seed(t)
		defer st.Close()

		// Old order step 1: negate labels while attestations exist.
		if err := mgr.NegateAllLabelsForDID(ctx, did, "admin_revoke"); err != nil {
			t.Fatal(err)
		}
		labels, _ := st.GetActiveLabelsForDID(ctx, did)
		if len(labels) != 0 {
			t.Fatalf("after negate: expected 0 active labels, got %d", len(labels))
		}

		// Reverify runs in the gap — attestations still present.
		sched := scheduler.New(mgr, st, time.Hour)
		if err := sched.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}

		// BUG: labels got re-issued from the surviving attestation.
		labels, _ = st.GetActiveLabelsForDID(ctx, did)
		if len(labels) == 0 {
			t.Fatal("expected labels to be re-issued (demonstrating the race); got 0")
		}
	})

	t.Run("fixed_order_delete_attestations_first_blocks_reissue", func(t *testing.T) {
		st, mgr := seed(t)
		defer st.Close()

		// Fixed order step 1: delete attestations first.
		if _, err := st.DeleteAllAttestationsForDID(ctx, did); err != nil {
			t.Fatal(err)
		}

		// Reverify runs in the gap — attestations are gone.
		sched := scheduler.New(mgr, st, time.Hour)
		if err := sched.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}

		// No re-issue: scheduler found no attestations for this DID.
		// Existing labels are untouched (still 2) — that's fine,
		// step 2 (NegateAllLabelsForDID) cleans them up.
		labels, _ := st.GetActiveLabelsForDID(ctx, did)
		if len(labels) != 2 {
			t.Errorf("after attestation delete + reverify: expected 2 (originals intact), got %d", len(labels))
		}

		// Fixed order step 2: negate labels.
		if err := mgr.NegateAllLabelsForDID(ctx, did, "admin_revoke"); err != nil {
			t.Fatal(err)
		}
		labels, _ = st.GetActiveLabelsForDID(ctx, did)
		if len(labels) != 0 {
			t.Errorf("after full fixed revoke: expected 0 active labels, got %d", len(labels))
		}

		// Final reverify: still clean — no attestations, no re-issue.
		if err := sched.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		labels, _ = st.GetActiveLabelsForDID(ctx, did)
		if len(labels) != 0 {
			t.Errorf("reverify after fixed revoke: got %d active labels, want 0", len(labels))
		}
	})
}

// Idempotent revoke of an unknown DID returns 200 with zero counts.
func TestRevokeEndpoint_Idempotent(t *testing.T) {
	dbPath := t.TempDir() + "/revoke-idemp.sqlite"
	st, err := store.New(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	keyPath := t.TempDir() + "/signing.key"
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, _ := label.NewSigner(keyPath)
	mgr := label.NewManager(signer, st, &passDNS{}, &passDomain{method: "handle"})
	rv := &revoker{store: st, manager: mgr, adminToken: "test-token"}

	const did = "did:plc:idempotentidempotentidemp"
	req := httptest.NewRequest(http.MethodPost, "/admin/revoke?did="+did, nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	rv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent revoke of unknown DID: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp revokeResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.AttestationsDeleted != 0 {
		t.Errorf("unknown DID: attestations_deleted=%d, want 0", resp.AttestationsDeleted)
	}
}

func TestDomainRevocationKeepsSiblingAndRejectsReplay(t *testing.T) {
	ctx := t.Context()
	st, err := store.New(t.TempDir() + "/labels.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := t.TempDir() + "/key"
	if err := label.GenerateKey(key); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	dnsCheck := &passDNS{}
	mgr := label.NewManager(signer, st, dnsCheck, &passDomain{method: "handle"})
	const did = "did:plc:aaaaaaaaaaaaaaaayrhlgdoj"
	event := func(domain, selector string) {
		t.Helper()
		if err := handleAttestation(ctx, st, mgr, jetstream.ReceivedAttestation{Operation: "create", DID: did, RKey: domain, Domain: domain, DKIMSelectors: []string{selector + "r", selector + "e"}, RelayMember: true}); err != nil {
			t.Fatal(err)
		}
	}
	event("one.test", "old")
	event("two.test", "other")
	handler := newLabelerHandler(server.New(st, signer.DID()), prometheus.NewRegistry(), http.NotFoundHandler(), http.NotFoundHandler(), &revoker{store: st, manager: mgr, adminToken: "secret"}, http.NotFoundHandler())
	revoke := func(domain, selector string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/admin/revoke-domain?did="+did+"&domain="+domain+"&selector="+selector, nil)
		req.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("revoke %s: %d %s", domain, w.Code, w.Body.String())
		}
	}
	dnsCheck.before = func(string) {
		revoke("one.test", "old")
		active, err := st.GetActiveLabelsForDID(ctx, did)
		if err != nil || len(active) != 2 {
			t.Fatalf("sibling labels during recheck: %+v, %v", active, err)
		}
	}
	if err := handleAttestation(ctx, st, mgr, jetstream.ReceivedAttestation{
		Operation: "update", DID: did, RKey: "two.test", Domain: "two.test", DKIMSelectors: []string{"othere", "otherr"}, RelayMember: true,
	}); err != nil {
		t.Fatal(err)
	}
	dnsCheck.before = nil
	for _, value := range []string{"clean-sender", "other-did-label"} {
		_, err := st.InsertLabel(ctx, &store.Label{Src: signer.DID(), URI: did, Val: value, Cts: time.Now().UTC().Format(time.RFC3339), Sig: []byte("sig"), RawCBOR: []byte("raw")})
		if err != nil {
			t.Fatal(err)
		}
	}
	revoke("one.test", "old")
	event("one.test", "old")
	if err := handleAttestation(ctx, st, mgr, jetstream.ReceivedAttestation{Operation: "delete", DID: did, RKey: "one.test"}); err != nil {
		t.Fatal(err)
	}
	atts, err := st.GetAttestationsForDID(ctx, did)
	if err != nil || len(atts) != 1 || atts[0].Domain != "two.test" {
		t.Fatalf("remaining attestations %+v: %v", atts, err)
	}
	labels, err := st.GetActiveLabelsForDID(ctx, did)
	if err != nil || len(labels) != 4 {
		t.Fatalf("sibling labels %+v: %v", labels, err)
	}
	revoke("two.test", "other")
	revoke("two.test", "other")
	history, err := st.GetLabelsSince(ctx, 0, 20)
	if err != nil || len(history) != 7 {
		t.Fatalf("label history %+v: %v", history, err)
	}
	labels, err = st.GetActiveLabelsForDID(ctx, did)
	if err != nil || len(labels) != 1 || labels[0].Val != "other-did-label" {
		t.Fatalf("unrelated DID label lost: %+v %v", labels, err)
	}
	event("one.test", "new")
	revoke("one.test", "old")
	event("one.test", "old")
	labels, err = st.GetActiveLabelsForDID(ctx, did)
	if err != nil || len(labels) != 2 {
		t.Fatalf("re-enrolled labels %+v: %v", labels, err)
	}
}

func TestManualReverifyKeepsSiblingLabels(t *testing.T) {
	ctx := t.Context()
	st, err := store.New(t.TempDir() + "/labels.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := t.TempDir() + "/key"
	if err := label.GenerateKey(key); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	dnsCheck := &passDNS{}
	mgr := label.NewManager(signer, st, dnsCheck, &passDomain{method: "handle"})
	const did = "did:plc:aaaaaaaaaaaaaaaayrhlgdoj"
	const siblingDomain = "sibling.test"
	for _, domain := range []string{"removed.test", siblingDomain} {
		att := &store.Attestation{
			DID: did, RKey: domain, Domain: domain, DKIMSelectors: []string{"signer"},
			RelayMember: true, NextCheckAt: time.Now().Add(time.Hour),
		}
		if err := st.UpsertAttestation(ctx, att); err != nil {
			t.Fatal(err)
		}
		if _, _, err := mgr.ProcessAttestation(ctx, att); err != nil {
			t.Fatal(err)
		}
	}
	sibling, err := st.GetAttestation(ctx, did, siblingDomain)
	if err != nil || sibling == nil {
		t.Fatalf("get sibling: %+v, %v", sibling, err)
	}
	dnsCheck.before = func(domain string) {
		if domain != siblingDomain {
			return
		}
		if err := mgr.RevokeDomain(ctx, did, "removed.test", "signer"); err != nil {
			t.Fatal(err)
		}
		active, err := st.GetActiveLabelsForDID(ctx, did)
		if err != nil || len(active) != 2 {
			t.Fatalf("sibling labels during manual reverify: %+v, %v", active, err)
		}
		got, err := st.GetAttestation(ctx, did, siblingDomain)
		if err != nil || got == nil || !got.Verified || !got.LastVerified.Equal(sibling.LastVerified) || !got.NextCheckAt.IsZero() {
			t.Fatalf("sibling should still be verified and due during reverify: %+v, %v", got, err)
		}
	}
	handler := &reverifier{store: st, manager: mgr, adminToken: "secret"}
	req := httptest.NewRequest("POST", "/admin/reverify?did="+did, nil)
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("reverify: %d %s", w.Code, w.Body.String())
	}
	removed, err := st.GetAttestation(ctx, did, "removed.test")
	if err != nil || removed != nil {
		t.Fatalf("attestation should have been revoked during reverify: %+v, %v", removed, err)
	}
	got, err := st.GetAttestation(ctx, did, siblingDomain)
	if err != nil || got == nil || !got.Verified || !got.NextCheckAt.IsZero() {
		t.Fatalf("sibling after reverify: %+v, %v", got, err)
	}
}
