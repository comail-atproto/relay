// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// configureAdminTokenRotation keeps the raw admin-token overlap and the
// purpose-separated scoped Builders credentials in the same order.
func configureAdminTokenRotation(api *admin.API, current, previous string, verifier *sessions.Verifier) {
	api.SetPrevAdminToken(previous)
	api.SetBuildersAccess(admin.BuildersAPIToken(current), verifier)
}
