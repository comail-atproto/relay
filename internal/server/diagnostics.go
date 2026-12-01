// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
)

type verificationStatusResponse struct {
	DID          string              `json:"did"`
	Attestations []attestationStatus `json:"attestations"`
	ActiveLabels []string            `json:"activeLabels"`
}

type attestationStatus struct {
	Domain        string   `json:"domain"`
	Verified      bool     `json:"verified"`
	RelayMember   bool     `json:"relayMember"`
	LastVerified  string   `json:"lastVerified,omitempty"`
	DKIMSelectors []string `json:"dkimSelectors"`

	// Lifecycle details let account clients explain pending or failed checks.
	Status       string `json:"status"`                // "pending" | "verified" | "failed"
	FailureKind  string `json:"failureKind,omitempty"` // "" | "transient" | "action_required"
	Reason       string `json:"reason,omitempty"`      // last_error: human-readable failure detail
	AttemptCount int    `json:"attemptCount"`          // consecutive attempts since last success
	NextCheckAt  string `json:"nextCheckAt,omitempty"` // RFC3339; empty == due now
}

func (s *Server) handleGetVerificationStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	did := r.URL.Query().Get("did")
	if !didpkg.Valid(did) {
		http.Error(w, "did parameter required", http.StatusBadRequest)
		return
	}

	ctx := r.Context()

	atts, err := s.store.GetAttestationsForDID(ctx, did)
	if err != nil {
		log.Printf("getVerificationStatus attestations: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var attStatuses []attestationStatus
	for _, a := range atts {
		status := attestationStatus{
			Domain:        a.Domain,
			Verified:      a.Verified,
			RelayMember:   a.RelayMember,
			DKIMSelectors: a.DKIMSelectors,
			Status:        a.Status,
			FailureKind:   a.FailureKind,
			Reason:        a.LastError,
			AttemptCount:  a.AttemptCount,
		}
		if !a.LastVerified.IsZero() {
			status.LastVerified = a.LastVerified.Format("2006-01-02T15:04:05Z")
		}
		if !a.NextCheckAt.IsZero() {
			status.NextCheckAt = a.NextCheckAt.Format(time.RFC3339)
		}
		attStatuses = append(attStatuses, status)
	}
	if attStatuses == nil {
		attStatuses = []attestationStatus{}
	}

	labels, err := s.store.GetActiveLabelsForDID(ctx, did)
	if err != nil {
		log.Printf("getVerificationStatus labels: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var activeLabels []string
	for _, l := range labels {
		activeLabels = append(activeLabels, l.Val)
	}
	if activeLabels == nil {
		activeLabels = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(verificationStatusResponse{
		DID:          did,
		Attestations: attStatuses,
		ActiveLabels: activeLabels,
	})
}
