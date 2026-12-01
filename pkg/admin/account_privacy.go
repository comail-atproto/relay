// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"net/http"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type memberDeletionState struct {
	PendingDeletion bool   `json:"pendingDeletion"`
	CooldownEndsAt  string `json:"cooldownEndsAt,omitempty"`
}

func deletionState(request *relaystore.DeletionRequest) memberDeletionState {
	if request == nil || !request.IsActive() {
		return memberDeletionState{}
	}
	return memberDeletionState{PendingDeletion: true, CooldownEndsAt: request.CooldownEndsAt.UTC().Format(time.RFC3339)}
}

func (a *API) serveMemberPrivacy(w http.ResponseWriter, r *http.Request, did, operation string) {
	verified, ok := buildersAccountSession(r)
	if !ok || verified.DID != did {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch operation {
	case "data-export":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		WriteAccountExport(w, r, a.store, did, verified.Handle)
	case "deletion":
		if r.Method == http.MethodGet {
			request, err := a.store.GetDeletionRequest(r.Context(), did)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "store_error")
				return
			}
			writeJSON(w, http.StatusOK, deletionState(request))
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
