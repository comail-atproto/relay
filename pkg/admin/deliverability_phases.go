// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type deliverabilityAuth struct {
	DID    string
	Member *relaystore.Member
}

type deliverabilityMetrics struct {
	Total      int64
	Bounced    int64
	Complaints int64
	DailySends []int64
	Labels     []string
}

// validateDeliverabilityRequest authenticates the member's API key. The caller
// supplies the throttled source IP and resets its failure history on success;
// each authentication failure here consumes one attempt.
func (a *API) validateDeliverabilityRequest(r *http.Request, clientIP string) (*deliverabilityAuth, *deliverabilityHTTPError) {
	did := r.URL.Query().Get("did")
	if did == "" {
		return nil, deliverabilityErrf(http.StatusBadRequest, `{"error":"did query parameter required"}`)
	}
	if !didpkg.Valid(did) {
		return nil, deliverabilityErrf(http.StatusBadRequest, `{"error":"invalid DID format"}`)
	}

	apiKey := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		apiKey = strings.TrimPrefix(auth, "Bearer ")
	}
	if apiKey == "" {
		a.recordAuthFailure(clientIP)
		return nil, deliverabilityErrf(http.StatusUnauthorized, `{"error":"Authorization: Bearer <api_key> header required"}`)
	}

	member, domains, err := a.store.GetMemberWithDomains(r.Context(), did)
	if err != nil {
		log.Printf("member.deliverability: did=%s error=%v", loghash.ForLog(did), err)
		return nil, deliverabilityErrf(http.StatusInternalServerError, `{"error":"internal error"}`)
	}
	if member == nil {
		equalizeBcryptTiming(apiKey)
		a.recordAuthFailure(clientIP)
		return nil, deliverabilityErrf(http.StatusUnauthorized, `{"error":"authentication failed"}`)
	}

	// Account-level reads accept any scope, including legacy domain keys.
	_, ok, merr := a.matchMemberAPIKey(r.Context(), member.DID, domains, apiKey)
	if merr != nil {
		log.Printf("member.deliverability: did=%s match_err=%v", loghash.ForLog(member.DID), merr)
		return nil, deliverabilityErrf(http.StatusInternalServerError, `{"error":"internal error"}`)
	}
	if !ok {
		a.recordAuthFailure(clientIP)
		return nil, deliverabilityErrf(http.StatusUnauthorized, `{"error":"authentication failed"}`)
	}

	return &deliverabilityAuth{DID: did, Member: member}, nil
}

func (a *API) queryDeliverabilityMetrics(ctx context.Context, did string) (*deliverabilityMetrics, *deliverabilityHTTPError) {
	since14d := time.Now().UTC().AddDate(0, 0, -14)

	total, bounced, err := a.store.GetMessageCounts(ctx, did, since14d)
	if err != nil {
		log.Printf("member.deliverability: GetMessageCounts did=%s error=%v", loghash.ForLog(did), err)
		return nil, deliverabilityErrf(http.StatusInternalServerError, `{"error":"internal error"}`)
	}

	complaints, err := a.store.GetComplaintCount(ctx, did, since14d)
	if err != nil {
		log.Printf("member.deliverability: GetComplaintCount did=%s error=%v", loghash.ForLog(did), err)
		return nil, deliverabilityErrf(http.StatusInternalServerError, `{"error":"internal error"}`)
	}

	daily, err := a.store.GetDailySendCounts(ctx, did, 14)
	if err != nil {
		log.Printf("member.deliverability: GetDailySendCounts did=%s error=%v", loghash.ForLog(did), err)
		return nil, deliverabilityErrf(http.StatusInternalServerError, `{"error":"internal error"}`)
	}

	var labels []string
	if a.labelChecker != nil {
		labels, _ = a.labelChecker.QueryLabels(ctx, did)
	}

	return &deliverabilityMetrics{
		Total:      total,
		Bounced:    bounced,
		Complaints: complaints,
		DailySends: daily,
		Labels:     labels,
	}, nil
}

type deliverabilityHTTPError struct {
	Status  int
	Message string
}

func deliverabilityErrf(status int, message string) *deliverabilityHTTPError {
	return &deliverabilityHTTPError{Status: status, Message: message}
}
