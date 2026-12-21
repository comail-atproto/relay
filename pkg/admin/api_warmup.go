// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// --- Warmup ---

// SetWarmupSender wires the operator-initiated warmup path. Nil disables
// the /admin/warmup endpoint (returns 501).
func (a *API) SetWarmupSender(ws *relay.WarmupSender) {
	a.warmup = ws
}

// WarmupSeedCount returns the number of configured seed addresses, or 0
// if warmup is not configured. Used by the UI to show/hide the button.
func (a *API) WarmupSeedCount() int {
	if a.warmup == nil {
		return 0
	}
	return a.warmup.SeedCount()
}

// SendWarmup is the in-process entry point for warmup sends (used by the
// UI handler). Callers get the result directly without HTTP round-tripping.
func (a *API) SendWarmup(ctx context.Context, did string) (*relay.WarmupResult, error) {
	if a.warmup == nil {
		return nil, fmt.Errorf("warmup not configured")
	}
	return a.warmup.SendBatch(ctx, did)
}

// handleWarmup sends a batch of warmup emails on behalf of a member.
// POST /admin/warmup?did=did:plc:... — admin-authenticated.
func (a *API) handleWarmup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.requireAuth(w, r) {
		return
	}
	if a.warmup == nil {
		http.Error(w, "warmup not configured — set WARMUP_SEED_ADDRESSES", http.StatusNotImplemented)
		return
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid warmup query", http.StatusBadRequest)
		return
	}
	if query.Has("domain") {
		http.Error(w, "warmup domain selection requires the operator socket", http.StatusBadRequest)
		return
	}
	did := query.Get("did")
	if did == "" {
		http.Error(w, "did query parameter required", http.StatusBadRequest)
		return
	}
	if !didpkg.Valid(did) {
		http.Error(w, "invalid DID format", http.StatusBadRequest)
		return
	}

	result, err := a.warmup.SendBatch(r.Context(), did)
	if err != nil {
		log.Printf("admin.warmup: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("admin.warmup: did=%s sent=%d failed=%d", loghash.ForLog(did), result.Sent, result.Failed)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
