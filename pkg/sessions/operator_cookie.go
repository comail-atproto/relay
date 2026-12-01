// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"log"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// SetOperatorCookie plants the operator ticket JWT as an HttpOnly Secure
// SameSite=Lax cookie scoped to "/" on the admin host. Path="/" (not
// "/ui"): the admin host serves /ui AND /admin/*, and a /ui-scoped cookie
// would be withheld from /admin/*. MaxAge mirrors the ticket window.
func SetOperatorCookie(w http.ResponseWriter, ticket string) {
	http.SetCookie(w, &http.Cookie{
		Name:     OperatorCookieName,
		Value:    ticket,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   operatorCookieMaxAge,
	})
}

// RefreshOperatorSession re-mints an already-verified operator session as a
// fresh FlowOperator ticket bound to the same DID and User-Agent. The
// caller must verify the session and current role first; the renewal runs
// only after authorization succeeded. Nil issuer or missing DID/UA is a
// no-op, never a grant.
func RefreshOperatorSession(w http.ResponseWriter, issuer *Issuer, did, ua string) {
	if issuer == nil || did == "" || ua == "" {
		return
	}
	tok, err := issuer.IssueWithTTL(did, "", "", ua, FlowOperator, OperatorTicketTTL)
	if err != nil {
		log.Printf("operator.session.refresh_failed: did_hash=%s err=%v", loghash.ForLog(did), err)
		return
	}
	SetOperatorCookie(w, tok)
}
