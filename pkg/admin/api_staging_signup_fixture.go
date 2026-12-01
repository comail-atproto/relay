// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/did"
)

// SetStagingSignupFixture registers fixture inspection only after
// the runtime's staging host/marker checks, and only for the configured DID.
func (a *API) SetStagingSignupFixture(stagingVerified bool, fixtureDID string, consoleAdmission func(context.Context, string) bool) {
	if !stagingVerified || !did.Valid(fixtureDID) {
		return
	}
	a.mux.HandleFunc("GET /admin/staging/signup-fixture/{did}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !a.requireAuth(w, r) {
			return
		}
		writeError := func(status int, message string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
		}
		if r.PathValue("did") != fixtureDID {
			writeError(http.StatusForbidden, "fixture not allowed")
			return
		}
		if consoleAdmission == nil {
			writeError(http.StatusServiceUnavailable, "fixture admission unavailable")
			return
		}
		member, err := a.store.GetMember(r.Context(), fixtureDID)
		if err != nil {
			writeError(http.StatusInternalServerError, "fixture status unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			DID                     string `json:"did"`
			Environment             string `json:"environment"`
			Enrolled                bool   `json:"enrolled"`
			BuildersConsoleAdmitted bool   `json:"buildersConsoleAdmitted"`
		}{DID: fixtureDID, Environment: "staging", Enrolled: member != nil,
			BuildersConsoleAdmitted: consoleAdmission(r.Context(), fixtureDID)})
	})
}
