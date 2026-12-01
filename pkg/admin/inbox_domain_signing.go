// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

var ErrInboxDomainNotAuthorized = errors.New("domain is not authorized for Inbox")

// SetInboxDomainProvisionAuthorizer installs a check that binds the DID, domain,
// and claim to current verified Inbox ownership and an active plan.
func (a *API) SetInboxDomainProvisionAuthorizer(check func(context.Context, string, string, string) error) {
	a.inboxDomainProvisionAuthorizer = check
}

// SetInboxDomainProvisionToken sets the dedicated provisioning credential.
// The route also requires an authoritative ownership check.
func (a *API) SetInboxDomainProvisionToken(token string) {
	if len(token) < 32 {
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
	a.provisionDomain(w, r, a.store.ProvisionInboxDomain, a.inboxDomainProvisionAuthorizer)
}
