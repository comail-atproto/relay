// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// unrevoker handles POST /admin/unrevoke?did=<did> for authenticated
// re-enrollment after member deletion or GDPR erasure. Clearing the revocation
// tombstone allows new attestations; clearing an absent tombstone is a no-op.
//
// Only the relay's authenticated re-enrollment queue (pending_unrevocations)
// may request this operation through the admin-token gate. Jetstream, bootstrap,
// and unauthenticated ingest must never clear revocation tombstones.
//
// Revoke deleted the attestations, so immediate reverify would have no work.
// Label re-issue waits for the PDS to republish an attestation and Jetstream
// to store it for inline verification or reconciliation.
type unrevoker struct {
	store      *store.Store
	adminToken string
}

type unrevokeResponse struct {
	DID    string `json:"did"`
	Reason string `json:"reason"`
}

func (uv *unrevoker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if uv.adminToken != "" {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(uv.adminToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	did := r.URL.Query().Get("did")
	if did == "" || !reverifyValidDID.MatchString(did) {
		http.Error(w, "valid did parameter required", http.StatusBadRequest)
		return
	}
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "reenroll"
	}

	ctx := r.Context()

	if err := uv.store.ClearRevoked(ctx, did); err != nil {
		log.Printf("unrevoke did=%s: clear_revoked_error=%v", loghash.ForLog(did), err)
		http.Error(w, "failed to clear revoked", http.StatusInternalServerError)
		return
	}

	log.Printf("unrevoke: did=%s reason=%q", loghash.ForLog(did), reason)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(unrevokeResponse{
		DID:    did,
		Reason: reason,
	})
}
