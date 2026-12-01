// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// DomainInboundController owns the DNS observation and propagation policy
// around the atomic inbound-routing store change.
type DomainInboundController struct {
	Store       DomainInboundStore
	DNSVerifier interface {
		Verify(context.Context, string, []string) dns.Result
	}
	Timeout time.Duration
}

func (a *API) serveInboundPolicy(w http.ResponseWriter, r *http.Request, domain string) {
	verified, ok := buildersAccountSession(r)
	if !ok {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	controller := DomainInboundController{Store: a.store, DNSVerifier: a.consoleDomain.DNSVerifier, Timeout: a.consoleDomain.Timeout}
	controller.ServeOwnerDomain(w, r, verified.DID, domain)
}

const DomainInboundDNSGrace = 48 * time.Hour

type DomainInboundStore interface {
	GetMemberDomain(context.Context, string) (*relaystore.MemberDomain, error)
	GetDomainInboundStateForOwner(ctx context.Context, domain, ownerDID string) (relaystore.DomainInboundState, error)
}

type DomainInboundModeResponse struct {
	Domain                     string                 `json:"domain"`
	DesiredMode                string                 `json:"desiredMode"`
	EffectiveMode              string                 `json:"effectiveMode"`
	TransitionStatus           string                 `json:"transitionStatus"`
	DNSClassification          string                 `json:"dnsClassification"`
	DNSMatchesDesiredMode      bool                   `json:"dnsMatchesDesiredMode"`
	MXRecords                  []DomainDetailMXRecord `json:"mxRecords"`
	RequiredMXHost             string                 `json:"requiredMxHost"`
	RequiredMXPreference       uint16                 `json:"requiredMxPreference"`
	NullMXValue                string                 `json:"nullMxValue"`
	ForwardTo                  string                 `json:"forwardTo,omitempty"`
	RequiresDomainConfirmation bool                   `json:"requiresDomainConfirmation"`
	OperatorChoiceRecorded     bool                   `json:"operatorChoiceRecorded"`
	DNSMatchAt                 string                 `json:"dnsMatchAt,omitempty"`
	PropagationEndsAt          string                 `json:"propagationEndsAt,omitempty"`
	Version                    int64                  `json:"version"`
	UpdatedAt                  string                 `json:"updatedAt"`
}

func ClassifyInboundMX(records []DomainDetailMXRecord) string {
	if len(records) == 0 {
		return "missing"
	}
	var null, comail, external bool
	for _, record := range records {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Host)), ".")
		switch {
		case host == "" && record.Preference == 0:
			null = true
		case host == "smtp.atmos.email" || host == "smtp.comail.at":
			comail = true
		default:
			external = true
		}
	}
	if null && !comail && !external {
		return "null"
	}
	if comail && !null && !external {
		return "comail"
	}
	if external && !null && !comail {
		return "external"
	}
	return "mixed"
}

func (h *DomainInboundController) observeInboundMX(ctx context.Context, md *relaystore.MemberDomain) (string, []DomainDetailMXRecord) {
	if h.DNSVerifier == nil || md == nil || md.DKIMSelector == "" {
		return "unknown", []DomainDetailMXRecord{}
	}
	vctx, cancel := context.WithTimeout(ctx, h.timeout())
	defer cancel()
	result := h.DNSVerifier.Verify(vctx, md.Domain, []string{md.DKIMSelector + "r", md.DKIMSelector + "e"})
	return DomainInboundObservation(result)
}

// DomainInboundObservation gives member and operator views the same MX verdict.
func DomainInboundObservation(result dns.Result) (string, []DomainDetailMXRecord) {
	if result.MXLookupFailed {
		return "unknown", []DomainDetailMXRecord{}
	}
	records := make([]DomainDetailMXRecord, 0, len(result.MXRecords))
	for _, record := range result.MXRecords {
		records = append(records, DomainDetailMXRecord{Host: record.Host, Preference: record.Preference})
	}
	return ClassifyInboundMX(records), records
}

func DomainInboundDNSMatches(mode, classification string) bool {
	switch mode {
	case relaystore.InboundModeExternal:
		return classification == "external"
	case relaystore.InboundModeNone:
		return classification == "null"
	case relaystore.InboundModeForwardAll:
		return classification == "comail"
	default:
		return false
	}
}

func ReceivesAtComail(mode string) bool {
	return mode == relaystore.InboundModeForwardAll
}

func (h *DomainInboundController) domainInboundResponse(ctx context.Context, md *relaystore.MemberDomain, state relaystore.DomainInboundState) DomainInboundModeResponse {
	classification, mxRecords := h.observeInboundMX(ctx, md)
	resp := DomainInboundModeResponse{
		Domain:                     md.Domain,
		DesiredMode:                state.DesiredMode,
		EffectiveMode:              state.EffectiveMode,
		TransitionStatus:           state.TransitionStatus,
		DNSClassification:          classification,
		DNSMatchesDesiredMode:      DomainInboundDNSMatches(state.DesiredMode, classification),
		MXRecords:                  mxRecords,
		RequiredMXHost:             "smtp.atmos.email.",
		RequiredMXPreference:       10,
		NullMXValue:                "0 .",
		ForwardTo:                  md.ForwardTo,
		RequiresDomainConfirmation: true,
		OperatorChoiceRecorded:     !state.TransitionRequestedAt.IsZero(),
		Version:                    state.Version,
		UpdatedAt:                  state.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if !state.DNSMatchAt.IsZero() {
		resp.DNSMatchAt = state.DNSMatchAt.UTC().Format(time.RFC3339)
		if state.TransitionStatus == relaystore.InboundTransitionPropagating {
			resp.PropagationEndsAt = state.DNSMatchAt.Add(DomainInboundDNSGrace).UTC().Format(time.RFC3339)
		}
	}
	return resp
}

// ServeOwnerDomain reads the current routing policy and observes MX records.
func (h *DomainInboundController) ServeOwnerDomain(w http.ResponseWriter, r *http.Request, did, domain string) {
	md, err := h.Store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if md == nil || md.DID != did {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	store := h.Store
	state, err := store.GetDomainInboundStateForOwner(r.Context(), domain, did)
	if errors.Is(err, relaystore.ErrDomainInboundStateNotFound) || errors.Is(err, relaystore.ErrDomainInboundNotOwned) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		log.Printf("api.domain_inbound.get: did=%s domain=%s error=%v", loghash.ForLog(did), domain, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		writeJSON(w, http.StatusOK, h.domainInboundResponse(r.Context(), md, state))
		return
	}
	w.Header().Set("Allow", "GET, HEAD")
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (h *DomainInboundController) timeout() time.Duration {
	if h.Timeout > 0 {
		return h.Timeout
	}
	return 4 * time.Second
}
