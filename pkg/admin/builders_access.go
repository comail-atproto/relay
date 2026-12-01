// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// BuildersAPIToken is a separate, one-way derived service credential. Possession
// does not grant admin access or the ability to create member sessions.
func BuildersAPIToken(adminToken string) string {
	if adminToken == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(adminToken))
	mac.Write([]byte("comail-builders-api-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *API) SetBuildersAccess(token string, verifier *sessions.Verifier) {
	a.buildersToken, a.buildersVerifier = token, verifier
	if token == "" || a.prevAdminToken == "" {
		a.buildersPrevToken = ""
		return
	}
	a.buildersPrevToken = BuildersAPIToken(a.prevAdminToken)
}

// SetAccountsOrigin configures contact-verification links before serving requests.
func (a *API) SetAccountsOrigin(origin string) {
	a.accountsOrigin = strings.TrimRight(origin, "/")
}

func (a *API) authorizeBuilders(w http.ResponseWriter, r *http.Request) bool {
	deny := func(code int) bool { http.Error(w, "account access denied", code); return false }
	if r.URL.Path == "/admin/account/builders-membership" {
		if r.Method != http.MethodGet {
			return deny(http.StatusMethodNotAllowed)
		}
		subject := a.membershipSubject(r)
		if subject == "" {
			return deny(http.StatusUnauthorized)
		}
		ctx := context.WithValue(r.Context(), buildersMembershipAssertionContextKey{}, subject)
		*r = *r.WithContext(ctx)
		return true
	}
	if a.buildersVerifier == nil {
		return deny(http.StatusUnauthorized)
	}
	route, params, found := matchBuildersRoute(r.Method, r.URL.Path)
	session := r.Header.Get("X-Comail-Account-Session")
	if len(session) > 4096 {
		return deny(http.StatusUnauthorized)
	}
	verified, err := a.buildersVerifier.Verify(session, r.UserAgent(), sessions.FlowEnrollAuth)
	recovery := false
	if err != nil {
		verified, err = a.buildersVerifier.Verify(session, r.UserAgent(), sessions.FlowRecovery)
		recovery = err == nil
	}
	if err != nil {
		if a.authorizeWebhookSenderKey(r) {
			return true
		}
		return deny(http.StatusUnauthorized)
	}
	if !found || recovery && !route.recovery {
		return deny(http.StatusForbidden)
	}
	ctx := context.WithValue(r.Context(), buildersAccountSessionContextKey{}, verified)
	*r = *r.WithContext(ctx)
	did := verified.DID
	switch route.scope {
	case buildersScopeMember:
		if params["did"] != did {
			return deny(http.StatusForbidden)
		}
	case buildersScopePendingEnrollment:
		pending, err := a.store.GetPendingEnrollment(r.Context(), params["token"])
		if err != nil {
			return deny(http.StatusServiceUnavailable)
		}
		if pending == nil || pending.DID != did {
			return deny(http.StatusForbidden)
		}
	case buildersScopeDomain, buildersScopeVerifyDomain, buildersScopeInboundDomain:
		if route.scope == buildersScopeInboundDomain {
			queryDID, ok := accountDomainInboundDID(r)
			if !ok {
				writeError(w, http.StatusBadRequest, sentinelDomainInboundInvalid)
				return false
			}
			if queryDID != did {
				writeError(w, http.StatusNotFound, sentinelDomainInboundNotFound)
				return false
			}
		}
		md, err := a.store.GetMemberDomain(r.Context(), params["domain"])
		if err != nil {
			return deny(http.StatusServiceUnavailable)
		}
		// Verify-state handles pending domains before a MemberDomain exists;
		// its handler binds the enrollment token to the signed DID.
		if md == nil && route.scope != buildersScopeVerifyDomain || md != nil && md.DID != did {
			if route.scope == buildersScopeInboundDomain {
				writeError(w, http.StatusNotFound, sentinelDomainInboundNotFound)
				return false
			}
			return deny(http.StatusNotFound)
		}
	default:
		return deny(http.StatusForbidden)
	}
	return true
}

func (a *API) isBuildersRequest(r *http.Request) bool {
	provided, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	currentOK := subtle.ConstantTimeCompare([]byte(provided), []byte(a.buildersToken)) == 1
	previousOK := subtle.ConstantTimeCompare([]byte(provided), []byte(a.buildersPrevToken)) == 1
	return a.buildersToken != "" && currentOK || a.buildersPrevToken != "" && previousOK
}
