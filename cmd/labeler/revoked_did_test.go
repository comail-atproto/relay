// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// Events for revoked DIDs must not recreate attestations or labels. They must
// return success so expected drops do not count as consumer failures.
func TestHandleAttestation_RevokedDID_DropsSilently(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	keyPath := t.TempDir() + "/signing.key"
	if err := label.GenerateKey(keyPath); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := label.NewSigner(keyPath)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	mgr := label.NewManager(signer, st, &passDNS{}, &passDomain{method: "handle"})

	const did = "did:plc:aaaaaaaaaaaaaaaapfqquuov"
	if err := st.MarkRevoked(ctx, did, "operator_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}

	att := jetstream.ReceivedAttestation{
		DID:           did,
		RKey:          "rev.test",
		Domain:        "rev.test",
		DKIMSelectors: []string{"default"},
		RelayMember:   true,
		CreatedAt:     "2026-06-08T00:00:00Z",
		Operation:     "create",
		TimeUS:        1000,
	}
	if err := handleAttestation(ctx, st, mgr, att); err != nil {
		t.Fatalf("handleAttestation must drop silently for revoked DID, got err=%v", err)
	}

	stored, err := st.GetAttestation(ctx, did, "rev.test")
	if err != nil {
		t.Fatalf("GetAttestation: %v", err)
	}
	if stored != nil {
		t.Errorf("attestation row was created for revoked DID: %+v", stored)
	}
	labels, err := st.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		t.Fatalf("GetActiveLabelsForDID: %v", err)
	}
	if len(labels) != 0 {
		t.Errorf("labels issued for revoked DID = %d, want 0", len(labels))
	}

	// A subsequent UPDATE for the same record must also drop silently — the
	// real PDS event stream re-publishes attestation records and the
	// consumer must not start failing on the second event.
	att.Operation = "update"
	att.TimeUS = 2000
	if err := handleAttestation(ctx, st, mgr, att); err != nil {
		t.Errorf("handleAttestation(update) for revoked DID = %v, want nil", err)
	}
}

// Bootstrap must report revoked records as skipped, without processing them.
func TestBootstrap_RevokedDID_SkipsWithMarker(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaa47hs7bva"

	var onAttCalled int
	b, _ := newTestBootstrapper(t, "", func(att jetstream.ReceivedAttestation) error {
		onAttCalled++
		return nil
	})
	if err := b.store.MarkRevoked(context.Background(), did, "operator_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}

	req := httptest.NewRequest("POST", "/admin/bootstrap?did="+did, nil)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
	}
	if onAttCalled != 0 {
		t.Errorf("onAtt called %d times for revoked DID, want 0", onAttCalled)
	}
	if body := w.Body.String(); !strings.Contains(body, "did revoked") {
		t.Errorf("response body missing 'did revoked' marker: %s", body)
	}
}
