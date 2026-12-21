// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// revoker handles POST /admin/revoke?did=<did> after member deletion.
// It blocks new attestations, deletes stored attestations, then negates active
// labels. This order prevents ingest and reverify from re-issuing labels.
type revoker struct {
	store      *store.Store
	manager    *label.Manager
	adminToken string
}

type revokeResponse struct {
	DID                 string `json:"did"`
	AttestationsDeleted int    `json:"attestations_deleted"`
	Reason              string `json:"reason"`
}

func (rv *revoker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if rv.adminToken != "" {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(rv.adminToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	did := r.URL.Query().Get("did")
	if did == "" || !reverifyValidDID.MatchString(did) {
		http.Error(w, "valid did parameter required", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/admin/revoke-domain" {
		domain, selector := strings.ToLower(r.URL.Query().Get("domain")), r.URL.Query().Get("selector")
		if err := label.ValidateAttestation(did, domain, []string{selector}); err != nil {
			http.Error(w, "valid domain and signing selector required", http.StatusBadRequest)
			return
		}
		if err := rv.manager.RevokeDomain(r.Context(), did, domain, selector); err != nil {
			log.Printf("domain label revocation failed: %v", err)
			http.Error(w, "domain revocation incomplete", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
		return
	}
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "admin_revoke"
	}

	ctx := r.Context()

	// Mark revocation before deletion so the insert trigger blocks concurrent
	// Jetstream or bootstrap events from recreating attestations. Idempotent.
	if err := rv.store.MarkRevoked(ctx, did, reason); err != nil {
		log.Printf("revoke %s: mark_revoked_error=%v", did, err)
		http.Error(w, "failed to mark revoked", http.StatusInternalServerError)
		return
	}

	// Delete attestations before negating labels so reverify cannot read stale
	// rows and re-issue labels. Repeated deletion returns zero.
	deleted, err := rv.store.DeleteAllAttestationsForDID(ctx, did)
	if err != nil {
		log.Printf("revoke %s: delete_attestations_error=%v", did, err)
		http.Error(w, "failed to delete attestations", http.StatusInternalServerError)
		return
	}

	// Attestations remain deleted even if label negation partially fails.
	if err := rv.manager.NegateAllLabelsForDID(ctx, did, reason); err != nil {
		log.Printf("revoke %s: negate_error=%v (attestations already deleted)", did, err)
	}

	log.Printf("revoke: did=%s reason=%q attestations_deleted=%d", did, reason, deleted)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(revokeResponse{
		DID:                 did,
		AttestationsDeleted: deleted,
		Reason:              reason,
	})
}
