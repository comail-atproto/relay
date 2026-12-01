// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Match the delivery-status literals written by the delivery worker.
const (
	deliveryStatusSent    = "sent"
	deliveryStatusBounced = "bounced"
)

// Map delivery results, complaints, and domain verification to public webhook
// event names. Exclude inbound bounce_received rows to avoid double-counting.
// Domain verification and its webhook outbox rows share the enrollment transaction.
var publicEventSelectors = map[string][]relaystore.EventTypeSelector{
	relaystore.WebhookEventMessageDelivered:  {{ActionName: osprey.EventDeliveryResult, DeliveryStatus: deliveryStatusSent}},
	relaystore.WebhookEventMessageBounced:    {{ActionName: osprey.EventDeliveryResult, DeliveryStatus: deliveryStatusBounced}},
	relaystore.WebhookEventMessageComplained: {{ActionName: osprey.EventComplaintReceived}},
	relaystore.WebhookEventDomainVerified:    {{ActionName: relaystore.RelayEventDomainVerified}},
}

// Unfiltered reads include all delivery results, complaints, and domain verification.
var allPublicEventSelectors = []relaystore.EventTypeSelector{
	{ActionName: osprey.EventDeliveryResult},
	{ActionName: osprey.EventComplaintReceived},
	{ActionName: relaystore.RelayEventDomainVerified},
}

// Expose delivery metadata without internal labels, fingerprints, verdicts,
// rejection reasons, Kafka offsets, or raw payloads.
type eventItem struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	Timestamp       string `json:"timestamp"`
	Domain          string `json:"domain"`
	RecipientDomain string `json:"recipientDomain,omitempty"`
	SMTPCode        *int   `json:"smtpCode,omitempty"`
}

// NextCursor is opaque; null ends the page walk.
type eventsResponse struct {
	Events     []eventItem `json:"events"`
	NextCursor *string     `json:"nextCursor"`
}

const (
	eventsDefaultLimit = 50
	eventsMaxLimit     = 200
)

// HandleEventsAPI reads public events for the authenticated member only.
// Any valid member key permits this account-level read, regardless of domain
// scope. Staging and sending-status checks do not apply because no mail is
// queued; the shared lookup still enforces deletion state and key loading.
func (h *submissionHandler) HandleEventsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		sendAPIError(w, http.StatusMethodNotAllowed, "GET required", "METHOD_NOT_ALLOWED")
		return
	}

	did := r.URL.Query().Get("did")
	if did == "" {
		did = r.Header.Get("X-Atmos-DID")
	}
	if did == "" {
		sendAPIError(w, http.StatusBadRequest, "did query parameter or X-Atmos-DID header required", "AUTH_REQUIRED")
		return
	}
	if !didpkg.Valid(did) {
		sendAPIError(w, http.StatusBadRequest, "invalid DID format", "INVALID_REQUEST")
		return
	}

	apiKey := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		apiKey = strings.TrimPrefix(auth, "Bearer ")
	}
	if apiKey == "" {
		sendAPIError(w, http.StatusUnauthorized, "Authorization: Bearer <api_key> header required", "AUTH_REQUIRED")
		return
	}

	// Check the TCP-peer failure budget before lookup or bcrypt. A throttled
	// request keeps the authentication-failure body but returns 429.
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		log.Printf("events_api.auth_throttled: ip=%q", loghash.Member(ip))
		sendAPIError(w, http.StatusTooManyRequests, "authentication failed", "AUTH_FAILED")
		return
	}

	mwd, err := h.Lookup(r.Context(), did)
	if err != nil {
		log.Printf("events_api.lookup_error: did=%s error=%v", did, err)
		sendAPIError(w, http.StatusServiceUnavailable, "internal error", "INTERNAL_ERROR")
		return
	}
	if mwd == nil {
		// Do bcrypt work for an unknown DID to reduce credential enumeration.
		relay.VerifyAPIKey(apiKey, sendAPIDummyHash)
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return
	}

	// Try active account keys, then legacy domain hashes. Domain scope limits
	// sending, not access to the member's account-level event history.
	match, ok := mwd.MatchAPIKey(apiKey)
	if !ok {
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return
	}
	h.authThrottle.Reset(ip)

	// Update last-use synchronously with a two-second timeout; failures do not
	// block reading events. Named keys update their row, legacy matches their domain.
	stampCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	if match.KeyID != "" {
		if err := h.store.UpdateAPIKeyLastUsed(stampCtx, match.KeyID); err != nil {
			log.Printf("events_api.api_key_last_used.update_error: did=%s key_id=%s error=%v", did, match.KeyID, err)
		}
	} else if err := h.store.UpdateDomainAPIKeyLastUsed(stampCtx, match.ScopeDomain); err != nil {
		log.Printf("events_api.api_key_last_used.update_error: did=%s domain=%s error=%v", did, match.ScopeDomain, err)
	}
	cancel()

	q := r.URL.Query()

	limit := eventsDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			sendAPIError(w, http.StatusBadRequest, "limit must be a positive integer", "INVALID_REQUEST")
			return
		}
		limit = n
	}
	if limit > eventsMaxLimit {
		limit = eventsMaxLimit
	}

	selectors := allPublicEventSelectors
	if t := q.Get("type"); t != "" {
		sel, ok := publicEventSelectors[t]
		if !ok {
			sendAPIError(w, http.StatusBadRequest, "unknown event type", "INVALID_REQUEST")
			return
		}
		selectors = sel
	}

	// The since timestamp is an inclusive lower bound.
	var since time.Time
	if v := q.Get("since"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			sendAPIError(w, http.StatusBadRequest, "since must be an RFC3339 timestamp", "INVALID_REQUEST")
			return
		}
		since = ts
	}

	filter := relaystore.ListRelayEventsByCursorFilter{
		SenderDID: mwd.DID,
		Selectors: selectors,
		Since:     since,
		Limit:     limit,
	}

	if v := q.Get("cursor"); v != "" {
		ct, cid, err := decodeEventCursor(v)
		if err != nil {
			sendAPIError(w, http.StatusBadRequest, "invalid cursor", "INVALID_REQUEST")
			return
		}
		filter.HasCursor = true
		filter.CursorTime = ct
		filter.CursorID = cid
	}

	events, err := h.store.ListRelayEventsByCursor(r.Context(), filter)
	if err != nil {
		log.Printf("events_api.list_error: did=%s error=%v", mwd.DID, err)
		sendAPIError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}

	items := make([]eventItem, 0, len(events))
	for _, e := range events {
		items = append(items, eventItem{
			ID:              fmt.Sprintf("evt_%d", e.ID),
			Type:            rowPublicType(e),
			Timestamp:       e.EventTimestamp.UTC().Format(time.RFC3339),
			Domain:          e.SenderDomain,
			RecipientDomain: e.RecipientDomain,
			SMTPCode:        e.SMTPCode,
		})
	}

	// A full page may have more rows; continue from its oldest timestamp and ID.
	// A short page ends the walk.
	var nextCursor *string
	if len(events) == limit {
		c := encodeEventCursor(events[len(events)-1])
		nextCursor = &c
	}

	writeEventsResponse(w, items, nextCursor)
}

// rowPublicType maps delivery and complaint actions; other actions return empty.
func rowPublicType(e relaystore.RelayEvent) string {
	switch e.ActionName {
	case osprey.EventDeliveryResult:
		if e.DeliveryStatus == deliveryStatusBounced {
			return relaystore.WebhookEventMessageBounced
		}
		return relaystore.WebhookEventMessageDelivered
	case osprey.EventComplaintReceived:
		return relaystore.WebhookEventMessageComplained
	case relaystore.RelayEventDomainVerified:
		return relaystore.WebhookEventDomainVerified
	default:
		return ""
	}
}

// Encode the keyset timestamp and ID as unpadded base64url. The timestamp
// uses RFC3339 to match the store's second-precision pagination.
func encodeEventCursor(e relaystore.RelayEvent) string {
	payload := e.EventTimestamp.Format(time.RFC3339) + "|" + strconv.FormatInt(e.ID, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

// Malformed cursor encoding, timestamps, or IDs become client errors.
func decodeEventCursor(s string) (time.Time, int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("cursor: invalid encoding")
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, 0, fmt.Errorf("cursor: malformed payload")
	}
	ts, err := time.Parse(time.RFC3339, parts[0])
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("cursor: malformed timestamp")
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("cursor: malformed id")
	}
	return ts, id, nil
}

func writeEventsResponse(w http.ResponseWriter, events []eventItem, nextCursor *string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(eventsResponse{Events: events, NextCursor: nextCursor})
}
