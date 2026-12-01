// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

// HTTP authentication tests use a fixed clock and a small failure budget.
// Window expiry is covered by pkg/relay/auth_throttle_test.go.

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

const (
	throttleDID    = "did:plc:throttleaaaaaaaaaaaaaaaa"
	throttleDomain = "throttle.example.com"
	throttleBadKey = "test-invalid-key"
)

// fixedClock keeps failures in the same window throughout the test.
func fixedClock() func() time.Time {
	t := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time { return t }
}

func installThrottle(api *API) {
	api.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, fixedClock())
}

func statusReqIP(did, key, remoteAddr string) *http.Request {
	r := selfStatusReq(did, key)
	r.RemoteAddr = remoteAddr
	return r
}

func statusCode(api *API, r *http.Request) int {
	w := httptest.NewRecorder()
	api.handleMemberSelfStatus(w, r)
	return w.Code
}

func TestAuthThrottleHTTP_LimitThen429(t *testing.T) {
	api, store := testAdminAPI(t)
	enrollWithAPIKey(t, store, throttleDID, throttleDomain)
	installThrottle(api)

	const ip = "203.0.113.7:5555"
	for i := 1; i <= 3; i++ {
		if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, ip)); code != http.StatusUnauthorized {
			t.Fatalf("bad-key attempt %d: code=%d, want 401", i, code)
		}
	}
	if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, ip)); code != http.StatusTooManyRequests {
		t.Fatalf("attempt over limit: code=%d, want 429", code)
	}
}

func TestAuthThrottleHTTP_PerIPIndependent(t *testing.T) {
	api, store := testAdminAPI(t)
	enrollWithAPIKey(t, store, throttleDID, throttleDomain)
	installThrottle(api)

	const hot = "203.0.113.7:5555"
	for i := 0; i < 4; i++ {
		statusCode(api, statusReqIP(throttleDID, throttleBadKey, hot))
	}
	if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, hot)); code != http.StatusTooManyRequests {
		t.Fatalf("hot IP should be throttled: code=%d, want 429", code)
	}

	const cold = "198.51.100.9:4444"
	if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, cold)); code != http.StatusUnauthorized {
		t.Fatalf("independent IP: code=%d, want 401 (must not inherit another IP's budget)", code)
	}
}

func TestAuthThrottleHTTP_ResetOnSuccess(t *testing.T) {
	api, store := testAdminAPI(t)
	goodKey := enrollWithAPIKey(t, store, throttleDID, throttleDomain)
	installThrottle(api)

	const ip = "203.0.113.7:5555"
	for i := 1; i <= 2; i++ {
		if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, ip)); code != http.StatusUnauthorized {
			t.Fatalf("pre-reset bad attempt %d: code=%d, want 401", i, code)
		}
	}
	if code := statusCode(api, statusReqIP(throttleDID, goodKey, ip)); code != http.StatusOK {
		t.Fatalf("valid key: code=%d, want 200", code)
	}
	for i := 1; i <= 2; i++ {
		if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, ip)); code != http.StatusUnauthorized {
			t.Fatalf("post-reset bad attempt %d: code=%d, want 401 (success must have reset the count)", i, code)
		}
	}
}

func TestAuthThrottleHTTP_ValidKeyUnaffected(t *testing.T) {
	api, store := testAdminAPI(t)
	goodKey := enrollWithAPIKey(t, store, throttleDID, throttleDomain)
	installThrottle(api)

	const attacker = "203.0.113.7:5555"
	for i := 0; i < 4; i++ {
		statusCode(api, statusReqIP(throttleDID, throttleBadKey, attacker))
	}
	if code := statusCode(api, statusReqIP(throttleDID, throttleBadKey, attacker)); code != http.StatusTooManyRequests {
		t.Fatalf("attacker IP should be throttled: code=%d, want 429", code)
	}

	const legit = "192.0.2.50:6666"
	if code := statusCode(api, statusReqIP(throttleDID, goodKey, legit)); code != http.StatusOK {
		t.Fatalf("legitimate key from a clean IP: code=%d, want 200", code)
	}
}
