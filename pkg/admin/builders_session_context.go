// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type buildersAccountSessionContextKey struct{}
type buildersMembershipAssertionContextKey struct{}

func buildersMembershipSubject(r *http.Request) string {
	subject, _ := r.Context().Value(buildersMembershipAssertionContextKey{}).(string)
	return subject
}

func buildersAccountSession(r *http.Request) (*sessions.Verified, bool) {
	verified, ok := r.Context().Value(buildersAccountSessionContextKey{}).(*sessions.Verified)
	return verified, ok && verified != nil
}
