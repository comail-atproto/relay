// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import "time"

// Operator session contract shared with the operator application: the
// cookie name, the signed ticket lifetime, and the cookie attributes the
// private network dashboard gate replays. The operator application owns browser
// login; Relay owns ticket issuance, verification, and renewal.
const (
	// OperatorCookieName carries the operator session ticket on the
	// private network admin host after the cross-host /ui/auth/handoff hop.
	// Distinct from member cookies so a leaked enroll-auth, recovery,
	// or signup-attest cookie can never authenticate the operator
	// surface.
	OperatorCookieName = "atmos_operator_session"

	// OperatorTicketTTL bounds both the signed ticket and the cookie.
	// Role checks apply on every request; active sessions renew after
	// half this window.
	OperatorTicketTTL = 7 * 24 * time.Hour

	operatorCookieMaxAge = int(OperatorTicketTTL / time.Second)
)
