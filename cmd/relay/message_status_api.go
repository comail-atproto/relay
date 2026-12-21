// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type messageStatusResponse struct {
	MessageID   int64      `json:"messageId"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"createdAt"`
	DeliveredAt *time.Time `json:"deliveredAt,omitempty"`
	SMTPCode    int        `json:"smtpCode,omitempty"`
	ErrorCode   string     `json:"errorCode,omitempty"`
}

func (h *submissionHandler) HandleMessageStatusAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		sendAPIError(w, http.StatusMethodNotAllowed, "GET required", "METHOD_NOT_ALLOWED")
		return
	}
	member, key := h.authenticateMemberRead(w, r)
	if member == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("messageID"), 10, 64)
	if err != nil || id <= 0 {
		sendAPIError(w, http.StatusNotFound, "message not found", "MESSAGE_NOT_FOUND")
		return
	}
	delivery, err := h.store.GetMemberMessageDelivery(r.Context(), member.DID, id)
	if err != nil {
		log.Printf("message_status_api.lookup_error: %v", err)
		sendAPIError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}
	if delivery == nil || !key.PermitsDomain(delivery.Domain) ||
		!slices.ContainsFunc(member.Domains, func(d relay.DomainInfo) bool {
			return strings.EqualFold(d.Domain, delivery.Domain)
		}) {
		sendAPIError(w, http.StatusNotFound, "message not found", "MESSAGE_NOT_FOUND")
		return
	}

	response := messageStatusResponse{
		MessageID: id,
		Status:    delivery.Status,
		CreatedAt: delivery.CreatedAt.UTC(),
	}
	if delivery.SMTPCode >= 200 && delivery.SMTPCode <= 599 {
		response.SMTPCode = delivery.SMTPCode
	}
	switch delivery.Status {
	case relaystore.MsgQueued:
	case relaystore.MsgSent:
		if !delivery.DeliveredAt.IsZero() {
			deliveredAt := delivery.DeliveredAt.UTC()
			response.DeliveredAt = &deliveredAt
		}
	case relaystore.MsgDeferred:
		response.ErrorCode = "DELIVERY_DEFERRED"
	case relaystore.MsgBounced:
		response.ErrorCode = "DELIVERY_REJECTED"
	case relaystore.MsgFailed:
		response.ErrorCode = "DELIVERY_FAILED"
	default:
		response.Status = relaystore.MsgDeliveryUnknown
		response.ErrorCode = "DELIVERY_UNKNOWN"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
