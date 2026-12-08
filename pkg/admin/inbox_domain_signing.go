// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/prometheus/client_golang/prometheus"
)

var ErrInboxDomainNotAuthorized = errors.New("domain is not authorized for Inbox")

// SetInboxDomainSigningMetric sets the optional provisioning counter.
func (a *API) SetInboxDomainSigningMetric(metric *prometheus.CounterVec) {
	a.inboxDomainSigningMetric = metric
}

// SetInboxDomainProvisionAuthorizer installs a check that binds the DID, domain,
// and claim to current verified Inbox ownership and an active plan.
func (a *API) SetInboxDomainProvisionAuthorizer(check func(context.Context, string, string, string) error) {
	a.inboxDomainProvisionAuthorizer = check
}

// SetInboxDomainProvisionToken sets the dedicated provisioning credential.
// The route also requires an authoritative ownership check.
func (a *API) SetInboxDomainProvisionToken(token string) {
	if ValidateInboxDomainProvisionToken(token, a.adminToken, a.prevAdminToken) != nil {
		a.inboxDomainProvisionToken = ""
		return
	}
	a.inboxDomainProvisionToken = token
}

func (a *API) serveInboxDomainProvision(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if a.inboxDomainProvisionToken == "" || a.inboxDomainProvisionAuthorizer == nil {
		http.NotFound(w, r)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(a.inboxDomainProvisionToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/internal/inbox/v1/domains/usage" {
		a.serveInboxDomainUsage(w, r)
		return
	}
	a.provisionDomain(w, r, a.provisionInboxDomain, a.inboxDomainProvisionAuthorizer)
}

func (a *API) provisionInboxDomain(ctx context.Context, did, domain, claim string, generate func() (relaystore.DomainSigningKeys, error)) (relaystore.DomainSigningKeys, error) {
	keys, err := a.store.ProvisionInboxDomain(ctx, did, domain, claim, generate)
	if a.inboxDomainSigningMetric != nil {
		outcome := "success"
		if errors.Is(err, relaystore.ErrAccountHandoffConflict) || errors.Is(err, relaystore.ErrAccountDeleting) || errors.Is(err, relaystore.ErrDomainInboxActive) {
			outcome = "refused"
		} else if err != nil {
			outcome = "error"
		}
		a.inboxDomainSigningMetric.WithLabelValues("provision", outcome).Inc()
	}
	return keys, err
}

func (a *API) serveInboxDomainUsage(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DID     string `json:"did"`
		Domain  string `json:"domain"`
		ClaimID string `json:"claim_id"`
		InUse   *bool  `json:"in_use"`
	}
	if !decodeAccountsRequest(w, r, &in) || !didpkg.Valid(in.DID) || !isValidDomain(in.Domain) || len(in.ClaimID) != 64 || in.InUse == nil {
		http.Error(w, "invalid Inbox usage", http.StatusBadRequest)
		return
	}
	if _, err := hex.DecodeString(in.ClaimID); err != nil {
		http.Error(w, "invalid Inbox usage", http.StatusBadRequest)
		return
	}
	in.Domain = strings.ToLower(in.Domain)
	if *in.InUse {
		a.provisionDomainClaim(w, r, in.DID, in.Domain, in.ClaimID, a.provisionInboxDomain, a.inboxDomainProvisionAuthorizer)
		return
	}
	if err := a.store.ReleaseInboxDomain(r.Context(), in.DID, in.Domain, in.ClaimID); err != nil {
		writeAccountHandoffError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"in_use": false})
}

// ValidateInboxDomainProvisionToken keeps existing read and admin credentials
// from acquiring Inbox provisioning access through configuration.
func ValidateInboxDomainProvisionToken(token, current, previous string) error {
	if len(token) < 32 || len(token) > 4096 || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("inbox domain provisioning needs a separate credential of at least 32 bytes")
	}
	for _, adminToken := range []string{current, previous} {
		if token == adminToken || token == AccountsServiceToken(adminToken) || token == BuildersAPIToken(adminToken) || token == accountsToken(adminToken, "comail-accounts-sending-dns-v1") {
			return errors.New("inbox domain provisioning requires a separate credential")
		}
	}
	return nil
}
