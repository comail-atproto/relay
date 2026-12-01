// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func (a *API) serveMemberAppGrants(w http.ResponseWriter, r *http.Request, did, sub string) {
	if sub != "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		grants, err := a.store.ListAppGrantsByMember(r.Context(), did)
		if err != nil {
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		if grants == nil {
			grants = []relaystore.AppGrant{}
		}
		writeJSON(w, http.StatusOK, grants)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
