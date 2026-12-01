// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// SetDeliveryReviewQueue attaches the existing queue to private operator commands.
func (a *API) SetDeliveryReviewQueue(queue *relay.Queue) { a.deliveryReview = queue }

func (a *API) handleDeliveryReviewList(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	if a.deliveryReview == nil {
		http.Error(w, "delivery review unavailable", http.StatusServiceUnavailable)
		return
	}
	entries, err := a.deliveryReview.ListDeliveryReview()
	if err != nil {
		http.Error(w, "delivery review unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (a *API) handleDeliveryReviewResolve(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	if a.deliveryReview == nil || a.store == nil {
		http.Error(w, "delivery review unavailable", http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid delivery ID", http.StatusBadRequest)
		return
	}
	var input struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid review request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid review request", http.StatusBadRequest)
		return
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if (input.Action != "requeue" && input.Action != "discard") || input.Reason == "" || len(input.Reason) > 1024 || strings.ContainsAny(input.Reason, "\x00\r\n") {
		http.Error(w, "action and review reason required", http.StatusBadRequest)
		return
	}
	if r.Header.Get("If-Match") == "" {
		http.Error(w, "select a current delivery version", http.StatusPreconditionRequired)
		return
	}
	version, err := strconv.Unquote(r.Header.Get("If-Match"))
	if err != nil || len(version) != 64 {
		http.Error(w, "invalid delivery version", http.StatusPreconditionFailed)
		return
	}
	err = a.deliveryReview.ResolveDeliveryReview(id, version, input.Action, func(entry *relay.QueueEntry) error {
		detail, _ := json.Marshal(input)
		// This is an audited request, not a claim that the later file mutation succeeded.
		if err := a.store.RecordOperatorAction(r.Context(), "admin-token", "admin-api", "request_delivery_review", strconv.FormatInt(id, 10), string(detail)); err != nil {
			return err
		}
		var pending bool
		var err error
		if strings.HasPrefix(entry.MemberDID, "did:operator:") {
			pending, err = a.store.MarkOperatorWarmupDeliveryUnknown(r.Context(), id, entry.To.Email)
		} else {
			pending, err = a.store.MarkMessageDeliveryUnknown(r.Context(), id, entry.MemberDID, entry.To.Email)
		}
		if err != nil {
			return err
		}
		if input.Action == "requeue" && !pending {
			return relay.ErrDeliveryReviewConflict
		}
		return nil
	})
	if err != nil {
		code := http.StatusInternalServerError
		message := "delivery review failed; inspect current state before retrying"
		switch {
		case os.IsNotExist(err):
			code = http.StatusNotFound
			message = "delivery entry is missing or already resolved"
		case errors.Is(err, relay.ErrDeliveryReviewChanged):
			code = http.StatusPreconditionFailed
			message = relay.ErrDeliveryReviewChanged.Error()
		case errors.Is(err, relay.ErrDeliveryInProgress), errors.Is(err, relay.ErrDeliveryReviewConflict), errors.Is(err, relay.ErrDeliveryReviewQueueFull):
			code = http.StatusConflict
			message = err.Error()
		case errors.Is(err, relay.ErrDeliveryReviewUnavailable):
			code = http.StatusServiceUnavailable
		}
		log.Printf("delivery.review: id=%d action=%s result=error error=%v", id, input.Action, err)
		http.Error(w, message, code)
		return
	}
	log.Printf("delivery.review: id=%d action=%s completed=true", id, input.Action)
	w.WriteHeader(http.StatusNoContent)
}
