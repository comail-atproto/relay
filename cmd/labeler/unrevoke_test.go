// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/store"
)

func TestUnrevokeEndpoint_ClearsTombstone_AllowsUpsertAgain(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	const did = "did:plc:unrevoketargetunrevoketarg"

	// Mark the DID as revoked -- simulating a prior member delete.
	if err := st.MarkRevoked(ctx, did, "operator_delete"); err != nil {
		t.Fatalf("MarkRevoked: %v", err)
	}

	// Confirm the trigger blocks the upsert before unrevoke.
	err = st.UpsertAttestation(ctx, &store.Attestation{
		DID: did, Domain: "x.test", Status: "pending",
		RelayMember: true, CreatedAt: time.Now().UTC(),
	})
	if !errors.Is(err, store.ErrDIDRevoked) {
		t.Fatalf("pre-unrevoke upsert: want ErrDIDRevoked, got %v", err)
	}

	uv := &unrevoker{store: st, adminToken: "test-token"}

	// POST /admin/unrevoke clears the tombstone.
	req := httptest.NewRequest(http.MethodPost, "/admin/unrevoke?did="+did+"&reason=reenroll", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unrevoke: status=%d body=%s", w.Code, w.Body.String())
	}
	var resp unrevokeResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.DID != did || resp.Reason != "reenroll" {
		t.Errorf("response: %+v", resp)
	}

	// The DID is no longer revoked.
	rev, err := st.IsRevoked(ctx, did)
	if err != nil || rev {
		t.Fatalf("IsRevoked after unrevoke = %v,%v want false,nil", rev, err)
	}

	// The attestation upsert now succeeds -- the trigger no longer blocks.
	if err := st.UpsertAttestation(ctx, &store.Attestation{
		DID: did, Domain: "x.test", Status: "pending",
		RelayMember: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertAttestation after unrevoke: %v", err)
	}
}

// TestUnrevokeEndpoint_MethodAndAuthGates covers the 405/401/400 paths.
func TestUnrevokeEndpoint_MethodAndAuthGates(t *testing.T) {
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	uv := &unrevoker{store: st, adminToken: "test-token"}
	const did = "did:plc:gatecheckgatecheckgatch"

	// 405 on GET.
	req := httptest.NewRequest(http.MethodGet, "/admin/unrevoke?did="+did, nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: got status=%d, want 405", w.Code)
	}

	// 401 without admin token.
	req = httptest.NewRequest(http.MethodPost, "/admin/unrevoke?did="+did, nil)
	w = httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no token: got status=%d, want 401", w.Code)
	}

	// 400 missing did.
	req = httptest.NewRequest(http.MethodPost, "/admin/unrevoke", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w = httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("no did: got status=%d, want 400", w.Code)
	}

	// 400 malformed did.
	req = httptest.NewRequest(http.MethodPost, "/admin/unrevoke?did=not-a-did", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w = httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad did: got status=%d, want 400", w.Code)
	}
}

// TestUnrevokeEndpoint_IdempotentOnNonRevokedDID: clearing a DID that
// was never revoked is a no-op 2xx -- the worker can retry safely.
func TestUnrevokeEndpoint_IdempotentOnNonRevokedDID(t *testing.T) {
	ctx := context.Background()
	st, err := store.New(":memory:")
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	const did = "did:plc:aaaaaaaaaaaaaaaam6jwg7p7"
	rev, err := st.IsRevoked(ctx, did)
	if err != nil || rev {
		t.Fatalf("precondition: DID should not be revoked")
	}

	uv := &unrevoker{store: st, adminToken: "test-token"}
	req := httptest.NewRequest(http.MethodPost, "/admin/unrevoke?did="+did, nil)
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	uv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent unrevoke: status=%d, want 200", w.Code)
	}

	rev, err = st.IsRevoked(ctx, did)
	if err != nil || rev {
		t.Errorf("after idempotent unrevoke: IsRevoked=%v,%v want false,nil", rev, err)
	}
}
