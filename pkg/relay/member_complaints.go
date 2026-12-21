// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// ServeMemberComplaints serves both member-key and signed Accounts reads.
// The caller authenticates the DID and supplies the scope of its credential.
func ServeMemberComplaints(w http.ResponseWriter, r *http.Request, store *relaystore.Store, accounts AccountReader, did string, key APIKeyMatch) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	writeError := func(status int, message, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message, "code": code})
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(http.StatusMethodNotAllowed, "GET required", "METHOD_NOT_ALLOWED")
		return
	}

	query := r.URL.Query()
	domain := strings.ToLower(strings.TrimSpace(query.Get("domain")))
	if domain == "" || len(domain) > 253 {
		writeError(http.StatusBadRequest, "a sending domain is required", "INVALID_REQUEST")
		return
	}
	domainNotFound := func() { writeError(http.StatusNotFound, "domain not found", "DOMAIN_NOT_FOUND") }
	if !key.PermitsDomain(domain) {
		domainNotFound()
		return
	}
	policy, err := accounts.GetMemberPolicyContext(r.Context(), did, domain)
	if errors.Is(err, sql.ErrNoRows) {
		domainNotFound()
		return
	}
	if err != nil {
		log.Printf("member_complaints.ownership_error: %v", err)
		writeError(http.StatusServiceUnavailable, "account state temporarily unavailable", "TEMPORARILY_UNAVAILABLE")
		return
	}
	if !policy.DomainOwned || policy.DeletionPending {
		domainNotFound()
		return
	}

	limit := 50
	if value := query.Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			writeError(http.StatusBadRequest, "limit must be a positive integer", "INVALID_REQUEST")
			return
		}
		limit = min(n, 200)
	}
	var before int64
	if value := query.Get("cursor"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			writeError(http.StatusBadRequest, "invalid cursor", "INVALID_REQUEST")
			return
		}
		before = id
	}

	const retention = 30 * 24 * time.Hour
	events, err := store.ListMemberComplaints(r.Context(), did, domain, time.Now().UTC().Add(-retention), before, limit+1)
	if err != nil {
		log.Printf("member_complaints.list_error: %v", err)
		writeError(http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}
	var nextCursor *int64
	if len(events) > limit {
		events = events[:limit]
		nextCursor = &events[limit-1].ID
	}
	_ = json.NewEncoder(w).Encode(struct {
		Events     []relaystore.ComplaintEvent `json:"events"`
		NextCursor *int64                      `json:"nextCursor"`
	}{Events: events, NextCursor: nextCursor})
}
