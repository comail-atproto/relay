// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
)

// authThrottleAllowed checks the RemoteAddr IP and writes 429 on refusal.
// Callers must record each subsequent authentication failure and reset the
// budget on success. Refused probes do not extend the failure window.
func (a *API) authThrottleAllowed(w http.ResponseWriter, r *http.Request) (ip string, ok bool) {
	ip = clientIPFromRemoteAddr(r.RemoteAddr)
	if a.authThrottle != nil && !a.authThrottle.Allowed(ip) {
		http.Error(w, `{"error":"too many failed authentication attempts, retry shortly"}`, http.StatusTooManyRequests)
		return ip, false
	}
	return ip, true
}

// recordAuthFailure ignores empty IPs and a disabled throttle.
func (a *API) recordAuthFailure(ip string) {
	if a.authThrottle == nil {
		return
	}
	a.authThrottle.RecordFailure(ip)
}

// resetAuthFailure clears the IP budget after successful authentication.
func (a *API) resetAuthFailure(ip string) {
	if a.authThrottle == nil {
		return
	}
	a.authThrottle.Reset(ip)
}
