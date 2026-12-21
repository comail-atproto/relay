// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func (h *submissionHandler) HandleComplaintsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		sendAPIError(w, http.StatusMethodNotAllowed, "GET required", "METHOD_NOT_ALLOWED")
		return
	}
	member, key := h.authenticateMemberRead(w, r)
	if member != nil {
		relay.ServeMemberComplaints(w, r, h.store, h.accounts, member.DID, key)
	}
}
