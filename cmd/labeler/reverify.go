// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// reverifyValidDID accepts did:plc and did:web identifiers.
var reverifyValidDID = regexp.MustCompile(`^did:(plc|web):[a-zA-Z0-9._:%-]+$`)

// reverifier handles POST /admin/reverify?did=<did>, checking stored
// attestations immediately after a member changes DNS. Bootstrap fetches
// records from the PDS; reverify uses the labeler's existing records.
type reverifier struct {
	store      *store.Store
	manager    *label.Manager
	adminToken string

	// Limit each DID to one reverify per minute.
	mu       sync.Mutex
	lastCall map[string]time.Time
}

type reverifyResponse struct {
	DID       string   `json:"did"`
	Processed int      `json:"processed"`
	Domains   []string `json:"domains"`
	Errors    []string `json:"errors,omitempty"`
}

func (rv *reverifier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

	if !rv.allowDID(did) {
		http.Error(w, "rate limited — try again later", http.StatusTooManyRequests)
		return
	}

	ctx := r.Context()
	atts, err := rv.store.GetAttestationsForDID(ctx, did)
	if err != nil {
		log.Printf("reverify: list attestations for %s: %v", did, err)
		http.Error(w, "failed to list attestations", http.StatusInternalServerError)
		return
	}

	resp := reverifyResponse{DID: did}
	for i := range atts {
		att := &atts[i]
		// Manual nudge: mark the row due now so the reconciler re-evaluates it
		// on its next tick regardless of the inline attempt's outcome. The
		// inline ProcessAttestation below gives the member immediate feedback.
		if uerr := rv.store.UpdateVerificationState(ctx, att.DID, att.Domain, store.VerificationState{
			Status:       "pending",
			AttemptCount: att.AttemptCount,
			// NextCheckAt zero → due now ('').
		}); uerr != nil {
			log.Printf("reverify %s/%s: mark due: %v", did, att.Domain, uerr)
			resp.Errors = append(resp.Errors, att.Domain+": "+uerr.Error())
			continue
		}
		if _, _, perr := rv.manager.ProcessAttestation(ctx, att); perr != nil {
			log.Printf("reverify %s/%s: %v", did, att.Domain, perr)
			resp.Errors = append(resp.Errors, att.Domain+": "+perr.Error())
			continue
		}
		resp.Processed++
		resp.Domains = append(resp.Domains, att.Domain)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// allowDID enforces a one-minute cooldown between reverify calls for each DID.
func (rv *reverifier) allowDID(did string) bool {
	const cooldown = time.Minute
	rv.mu.Lock()
	defer rv.mu.Unlock()
	if rv.lastCall == nil {
		rv.lastCall = make(map[string]time.Time)
	}
	last, ok := rv.lastCall[did]
	if ok && time.Since(last) < cooldown {
		return false
	}
	rv.lastCall[did] = time.Now()
	return true
}
