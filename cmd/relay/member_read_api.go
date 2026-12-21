// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// authenticateMemberRead checks credentials and returns the key scope for
// the caller to enforce. Sending gates do not prevent reading history.
func (h *submissionHandler) authenticateMemberRead(w http.ResponseWriter, r *http.Request) (*relay.MemberWithDomains, relay.APIKeyMatch) {
	did := r.URL.Query().Get("did")
	if did == "" {
		did = r.Header.Get("X-Atmos-DID")
	}
	if did == "" {
		sendAPIError(w, http.StatusBadRequest, "did query parameter or X-Atmos-DID header required", "AUTH_REQUIRED")
		return nil, relay.APIKeyMatch{}
	}
	if !didpkg.Valid(did) {
		sendAPIError(w, http.StatusBadRequest, "invalid DID format", "INVALID_REQUEST")
		return nil, relay.APIKeyMatch{}
	}

	apiKey := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		apiKey = strings.TrimPrefix(auth, "Bearer ")
	}
	if apiKey == "" {
		sendAPIError(w, http.StatusUnauthorized, "Authorization: Bearer <api_key> header required", "AUTH_REQUIRED")
		return nil, relay.APIKeyMatch{}
	}

	// Check the TCP-peer failure budget before lookup or bcrypt. A throttled
	// request keeps the authentication-failure body but returns 429.
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		log.Printf("member_read_api.auth_throttled: ip=%q", loghash.Member(ip))
		sendAPIError(w, http.StatusTooManyRequests, "authentication failed", "AUTH_FAILED")
		return nil, relay.APIKeyMatch{}
	}

	mwd, err := h.Lookup(r.Context(), did)
	if err != nil {
		log.Printf("member_read_api.lookup_error: did=%s error=%v", loghash.ForLog(did), err)
		sendAPIError(w, http.StatusServiceUnavailable, "internal error", "INTERNAL_ERROR")
		return nil, relay.APIKeyMatch{}
	}
	if mwd == nil {
		// Do bcrypt work for an unknown DID to reduce credential enumeration.
		relay.VerifyAPIKey(apiKey, sendAPIDummyHash)
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return nil, relay.APIKeyMatch{}
	}

	match, ok := mwd.MatchAPIKey(apiKey)
	if !ok {
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return nil, relay.APIKeyMatch{}
	}
	h.authThrottle.Reset(ip)

	// Update last-use synchronously with a two-second timeout; failures do not
	// block reading events. Named keys update their row, legacy matches their domain.
	stampCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	if match.KeyID != "" {
		if err := h.store.UpdateAPIKeyLastUsed(stampCtx, match.KeyID); err != nil {
			log.Printf("member_read_api.api_key_last_used.update_error: did=%s error=%v", loghash.ForLog(did), err)
		}
	} else if err := h.store.UpdateDomainAPIKeyLastUsed(stampCtx, match.ScopeDomain); err != nil {
		log.Printf("member_read_api.api_key_last_used.update_error: did=%s error=%v", loghash.ForLog(did), err)
	}
	cancel()

	return mwd, match
}
