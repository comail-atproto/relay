// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

const (
	sentinelDomainInboundNotFound = "domain_inbound_state_not_found"
	sentinelDomainInboundVersion  = "domain_inbound_version_conflict"
	sentinelDomainInboundInvalid  = "invalid_domain_inbound_state"
)

func parseAccountDomainInboundPath(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/admin/account/domains/")
	if !ok {
		return "", false
	}
	domain, suffix, found := strings.Cut(rest, "/")
	if !found || domain == "" || suffix != "inbound-mode" {
		return "", false
	}
	return domain, true
}

func accountDomainInboundDID(r *http.Request) (string, bool) {
	query := r.URL.Query()
	dids, ok := query["did"]
	if !ok || len(dids) != 1 || dids[0] == "" || len(query) != 1 {
		return "", false
	}
	return dids[0], true
}

// handleAccountDomainInbound exposes the existing atomic inbound-mode store
// operation to the Builders backend over the private admin transport.
func (a *API) handleAccountDomainInbound(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	domain, ok := parseAccountDomainInboundPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	did, ok := accountDomainInboundDID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, sentinelDomainInboundInvalid)
		return
	}
	if a.isBuildersRequest(r) {
		verified, ok := buildersAccountSession(r)
		if !ok || verified.DID != did {
			http.Error(w, "account access denied", http.StatusForbidden)
			return
		}
		did = verified.DID
	}

	switch r.Method {
	case http.MethodGet:
		state, err := a.store.GetDomainInboundStateForOwner(r.Context(), domain, did)
		if a.writeDomainInboundError(w, domain, err) {
			return
		}
		writeJSON(w, http.StatusOK, state)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// writeDomainInboundError maps store results to the private API sentinel
// contract. It returns true when it wrote a response.
func (a *API) writeDomainInboundError(w http.ResponseWriter, domain string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, relaystore.ErrDomainInboundStateNotFound), errors.Is(err, relaystore.ErrDomainInboundNotOwned):
		writeError(w, http.StatusNotFound, sentinelDomainInboundNotFound)
	case errors.Is(err, relaystore.ErrDomainInboundVersion):
		writeError(w, http.StatusConflict, sentinelDomainInboundVersion)
	case errors.Is(err, relaystore.ErrDomainInboundInvalid):
		writeError(w, http.StatusBadRequest, sentinelDomainInboundInvalid)
	default:
		log.Printf("admin.domain_inbound: domain=%s error=%v", loghash.ForLog(domain), err)
		http.Error(w, "store error", http.StatusInternalServerError)
	}
	return true
}
