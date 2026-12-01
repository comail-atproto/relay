// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// BounceReportingService keeps runtime control writes on Relay. Account handlers
// pass their verified session DID; the private API also permits operator reads.
type BounceReportingService interface {
	GetBounceReporting(context.Context, string) (*relaystore.BounceReportingStatus, error)
	SetBounceReporting(context.Context, string, bool) (*relaystore.BounceReportingStatus, error)
}

var ErrBounceReportingRestricted = errors.New("bounce reporting is controlled by the operator")
var ErrBounceReportingUnconfigured = errors.New("set up an active application mail route before enabling reports")
var ErrBounceReportingRateLimited = errors.New("reporting settings changed too quickly; wait and refresh before trying again")
var ErrBounceReportingRolloutFull = errors.New("the application reporting rollout is full; contact your operator")

const bounceReportingUnavailable = "could not read reporting settings; refresh before trying again"

// DecodeBounceReportingChange shares the bounded, boolean-only request contract
// between the private bearer API and the account session API.
func DecodeBounceReportingChange(w http.ResponseWriter, r *http.Request) (bool, error) {
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || input.Enabled == nil || decoder.Decode(&struct{}{}) != io.EOF {
		return false, errors.New("expected an enabled boolean")
	}
	return *input.Enabled, nil
}

// BounceReportingErrorResponse exposes policy errors while hiding private
// store and transport details. The private API handles missing members itself.
func BounceReportingErrorResponse(err error) (int, string) {
	switch {
	case errors.Is(err, ErrBounceReportingRateLimited):
		return http.StatusTooManyRequests, ErrBounceReportingRateLimited.Error()
	case errors.Is(err, ErrBounceReportingUnconfigured):
		return http.StatusConflict, ErrBounceReportingUnconfigured.Error()
	case errors.Is(err, ErrBounceReportingRolloutFull):
		return http.StatusConflict, ErrBounceReportingRolloutFull.Error()
	case errors.Is(err, ErrBounceReportingRestricted):
		return http.StatusForbidden, ErrBounceReportingRestricted.Error()
	default:
		return http.StatusServiceUnavailable, bounceReportingUnavailable
	}
}

func (a *API) SetBounceReportingService(service BounceReportingService) {
	a.bounceReporting = service
}

func (a *API) BounceReportingService() BounceReportingService { return a.bounceReporting }

func (a *API) handleBounceReporting(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	did := strings.TrimPrefix(r.URL.Path, "/admin/bounce-reporting/")
	if did == "" || strings.Contains(did, "/") {
		http.NotFound(w, r)
		return
	}
	if a.bounceReporting == nil {
		http.Error(w, "reporting settings unavailable", http.StatusServiceUnavailable)
		return
	}
	var result *relaystore.BounceReportingStatus
	var err error
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		result, err = a.bounceReporting.GetBounceReporting(r.Context(), did)
	case http.MethodPost:
		enabled, decodeErr := DecodeBounceReportingChange(w, r)
		if decodeErr != nil {
			http.Error(w, decodeErr.Error(), http.StatusBadRequest)
			return
		}
		result, err = a.bounceReporting.SetBounceReporting(r.Context(), did, enabled)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		status, message := BounceReportingErrorResponse(err)
		if errors.Is(err, relaystore.ErrMemberNotFound) && status != http.StatusTooManyRequests {
			status, message = http.StatusNotFound, bounceReportingUnavailable
		}
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
