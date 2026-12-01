// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// HTTP send, events, and XRPC share an authentication-failure budget keyed
// by the TCP peer in RemoteAddr. The relay terminates public TLS directly,
// so client-supplied forwarding headers must not change throttle identity.
// Throttled responses retain the authentication-failure body with status 429.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestClientIPUsesOnlyRemoteAddr(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{name: "IPv4", remoteAddr: "203.0.113.7:43210", want: "203.0.113.7"},
		{name: "bracketed IPv6", remoteAddr: "[2001:db8::7]:43210", want: "2001:db8::7"},
		{name: "host without port", remoteAddr: "local-test-peer", want: "local-test-peer"},
		{name: "empty", remoteAddr: "", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set("X-Forwarded-For", "198.51.100.99")
			req.Header.Set("X-Real-IP", "198.51.100.98")
			if got := clientIP(req); got != tc.want {
				t.Fatalf("clientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

// Protect the injectable clock because throttle checks and clock advances
// may run concurrently.
type httpThrottleClock struct {
	mu sync.Mutex
	t  time.Time
}

func newHTTPThrottleClock() *httpThrottleClock {
	return &httpThrottleClock{t: time.Unix(1_700_000_000, 0)}
}

func (c *httpThrottleClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *httpThrottleClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Leave this DID unseeded to exercise unknown-member bcrypt and throttling.
const unknownDID = "did:plc:aaaaaaaaaaaaaaaaz4uqrccn"

func badAuthSendAPIRequest(rig *sendAPITestRig, remoteAddr, xff string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/send?did="+unknownDID,
		strings.NewReader(validBody(rig)))
	req.Header.Set("Authorization", "Bearer wrong-key-not-real-00000")
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	return req
}

func badAuthEventsAPIRequest(remoteAddr, xff string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/v1/events?did="+unknownDID, nil)
	req.Header.Set("Authorization", "Bearer wrong-key-not-real-00000")
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	return req
}

func badAuthXRPCRequest(remoteAddr, xff string) *http.Request {
	req := httptest.NewRequest(http.MethodPost,
		"/xrpc/email.atmos.sendMessage", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer not-a-jwt")
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	return req
}

func TestHTTPAuthThrottle_SendAPI_RepeatedBadAuthReturns429(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.10:5000"
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d, want 401; body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled attempt: status=%d, want 429; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "AUTH_FAILED" {
		t.Errorf("429 body code=%q, want AUTH_FAILED", got)
	}
}

func TestHTTPAuthThrottle_EventsAPI_RepeatedBadAuthReturns429(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.11:5000"
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d, want 401; body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, ""))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled attempt: status=%d, want 429; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "AUTH_FAILED" {
		t.Errorf("429 body code=%q, want AUTH_FAILED", got)
	}
}

func TestHTTPAuthThrottle_XRPCSend_RepeatedBadAuthReturns429(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.withServiceAuth(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.12:5000"
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleXRPCSendMessage(rec, badAuthXRPCRequest(addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d, want 401; body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, badAuthXRPCRequest(addr, ""))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled attempt: status=%d, want 429; body=%q", rec.Code, rec.Body.String())
	}
	name, _ := decodeXRPCError(t, rec.Body.Bytes())
	if name != "AuthFailed" {
		t.Errorf("429 error name=%q, want AuthFailed", name)
	}
}

func TestHTTPAuthThrottle_RotatingXFFCannotEvadeThrottle_SendAPI(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.20:5000"
	xffs := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	for i, xff := range xffs {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, xff))
		if i < 3 {
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 401", i+1, xff, rec.Code)
			}
		} else {
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 429 — rotating XFF MUST NOT evade the throttle (key is RemoteAddr, not XFF)",
					i+1, xff, rec.Code)
			}
		}
	}
}

func TestHTTPAuthThrottle_RotatingXFFCannotEvadeThrottle_EventsAPI(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.21:5000"
	xffs := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	for i, xff := range xffs {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, xff))
		if i < 3 {
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 401", i+1, xff, rec.Code)
			}
		} else {
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 429 — rotating XFF MUST NOT evade the throttle",
					i+1, xff, rec.Code)
			}
		}
	}
}

func TestHTTPAuthThrottle_RotatingXFFCannotEvadeThrottle_XRPCSend(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.withServiceAuth(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.22:5000"
	xffs := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	for i, xff := range xffs {
		rec := httptest.NewRecorder()
		rig.h.HandleXRPCSendMessage(rec, badAuthXRPCRequest(addr, xff))
		if i < 3 {
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 401", i+1, xff, rec.Code)
			}
		} else {
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("attempt %d (xff=%s): status=%d, want 429 — rotating XFF MUST NOT evade the throttle",
					i+1, xff, rec.Code)
			}
		}
	}
}

func TestHTTPAuthThrottle_DifferentRemoteAddrIndependentBudgets(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(2, time.Minute, clk.Now)

	const addrA = "1.2.3.4:5000"
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addrA, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("IP A attempt %d: status=%d, want 401", i+1, rec.Code)
		}
	}
	req := badAuthSendAPIRequest(rig, addrA, "")
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("IP A 3rd attempt: status=%d, want 429", rec.Code)
	}

	const addrB = "5.6.7.8:5000"
	rec = httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addrB, ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("IP B (different RemoteAddr): status=%d, want 401 (not 429 -- independent budget)", rec.Code)
	}
}

func TestHTTPAuthThrottle_SuccessResetsIP(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.30:5000"

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad attempt %d: status=%d, want 401", i+1, rec.Code)
		}
	}

	goodReq := eventsRequest(rig, "")
	goodReq.RemoteAddr = addr
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, goodReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("good attempt: status=%d, want 200; body=%q", rec.Code, rec.Body.String())
	}

	// These failures stay below the limit only if successful auth reset the budget.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("post-reset bad attempt %d: status=%d, want 401 (not 429 -- Reset cleared history)", i+1, rec.Code)
		}
	}
}

func TestHTTPAuthThrottle_UnderLimitStill401(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(5, time.Minute, clk.Now)

	const addr = "203.0.113.40:5000"
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d (under limit): status=%d, want 401 (not 429)", i+1, rec.Code)
		}
		if got := decodeError(rec.Body.Bytes()).Code; got != "AUTH_FAILED" {
			t.Errorf("attempt %d: code=%q, want AUTH_FAILED", i+1, got)
		}
	}
}

// Advance the injected clock instead of sleeping to test failure expiry.
func TestHTTPAuthThrottle_WindowDrains(t *testing.T) {
	rig := newSendAPITestRig(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(2, time.Minute, clk.Now)

	const addr = "203.0.113.50:5000"
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d, want 401", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled attempt: status=%d, want 429", rec.Code)
	}

	clk.Advance(time.Minute + time.Second)

	rec = httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-window attempt: status=%d, want 401 (window drained)", rec.Code)
	}
}

// Share one throttle across all three handlers so switching endpoints cannot
// create a fresh budget.
func TestHTTPAuthThrottle_SharedAcrossSurfaces(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.withServiceAuth(t)
	clk := newHTTPThrottleClock()
	rig.h.authThrottle = relay.NewAuthFailureThrottle(3, time.Minute, clk.Now)

	const addr = "203.0.113.60:5000"

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, badAuthSendAPIRequest(rig, addr, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("send_api attempt %d: status=%d, want 401", i+1, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, badAuthEventsAPIRequest(addr, ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("events_api attempt: status=%d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	rig.h.HandleXRPCSendMessage(rec, badAuthXRPCRequest(addr, ""))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("xrpc_send attempt (shared budget exhausted): status=%d, want 429; body=%q", rec.Code, rec.Body.String())
	}
}
