// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

type controlledSafetyPolicyProvider struct {
	calls   atomic.Int64
	entered chan string
	release <-chan struct{}
}

func (p *controlledSafetyPolicyProvider) GetPolicyAuthoritative(ctx context.Context, did string) (*relay.LabelPolicy, error) {
	p.calls.Add(1)
	if p.entered != nil {
		p.entered <- did
	}
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &relay.LabelPolicy{HourlyLimitMultiplier: 1}, nil
}

func TestMemberStatusSuccessRateLimitBoundsAuthoritativeQueries(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:rrrrrrrrsssssssstttttttt"
	key := enrollWithAPIKey(t, store, did, "status-rate.example")
	provider := &controlledSafetyPolicyProvider{}
	api.SetSafetyPolicyProvider(provider)
	api.memberStatusGate = newMemberStatusGate(2, time.Minute, 1, 2, fixedClock())

	for i := 0; i < 2; i++ {
		if code := statusCode(api, statusReqIP(did, key, "203.0.113.20:4000")); code != http.StatusOK {
			t.Fatalf("allowed status request %d = %d, want 200", i+1, code)
		}
	}
	w := httptest.NewRecorder()
	api.handleMemberSelfStatus(w, statusReqIP(did, key, "203.0.113.20:4001"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("request over success limit = %d, want 429; body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("rate-limited response is missing Retry-After")
	}
	if got := provider.calls.Load(); got != 2 {
		t.Fatalf("authoritative policy calls = %d, want 2", got)
	}
}

func TestMemberStatusRejectsConcurrentQueryForSameMember(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:ccccccccddddddddeeeeeeee"
	key := enrollWithAPIKey(t, store, did, "status-concurrent.example")
	release := make(chan struct{})
	provider := &controlledSafetyPolicyProvider{entered: make(chan string, 1), release: release}
	api.SetSafetyPolicyProvider(provider)
	api.memberStatusGate = newMemberStatusGate(10, time.Minute, 1, 4, fixedClock())

	firstDone := make(chan int, 1)
	go func() {
		firstDone <- statusCode(api, statusReqIP(did, key, "203.0.113.21:4000"))
	}()
	select {
	case <-provider.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never reached authoritative provider")
	}

	if code := statusCode(api, statusReqIP(did, key, "203.0.113.21:4001")); code != http.StatusTooManyRequests {
		t.Fatalf("concurrent same-member request = %d, want 429", code)
	}
	if got := provider.calls.Load(); got != 1 {
		t.Fatalf("authoritative policy calls while first is blocked = %d, want 1", got)
	}
	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first request = %d, want 200", code)
	}
}

func TestMemberStatusGlobalConcurrencyBoundsDifferentMembers(t *testing.T) {
	api, store := testAdminAPI(t)
	didA := "did:plc:aaaaaaaabbbbbbbbcccccccc"
	didB := "did:plc:ddddddddeeeeeeeeffffffff"
	keyA := enrollWithAPIKey(t, store, didA, "status-global-a.example")
	keyB := enrollWithAPIKey(t, store, didB, "status-global-b.example")
	release := make(chan struct{})
	provider := &controlledSafetyPolicyProvider{entered: make(chan string, 1), release: release}
	api.SetSafetyPolicyProvider(provider)
	api.memberStatusGate = newMemberStatusGate(10, time.Minute, 1, 1, fixedClock())

	firstDone := make(chan int, 1)
	go func() {
		firstDone <- statusCode(api, statusReqIP(didA, keyA, "203.0.113.22:4000"))
	}()
	select {
	case <-provider.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never reached authoritative provider")
	}

	if code := statusCode(api, statusReqIP(didB, keyB, "198.51.100.22:4000")); code != http.StatusTooManyRequests {
		t.Fatalf("request over global concurrency = %d, want 429", code)
	}
	if got := provider.calls.Load(); got != 1 {
		t.Fatalf("authoritative policy calls while global slot is occupied = %d, want 1", got)
	}
	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first request = %d, want 200", code)
	}
}
