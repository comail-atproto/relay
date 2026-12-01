// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"
	"time"
)

func TestWarmupSender_SendOne_SkipsOpenBreaker(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 1,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	cb.RecordBounce("seed@gmail.com")

	insertCalled := false
	w := &WarmupSender{
		seedAddresses:      []string{"seed@gmail.com", "seed@proton.me"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		destinationBreaker: cb,
		// Intentionally nil queue — breaker-open path must not reach send.
		// A nil-pointer panic means the gate failed to short-circuit.
		queue: nil,
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			insertCalled = true
			return 0, nil
		},
	}

	result, err := w.SendOne(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("want nil error, got %v", err)
	}
	if result.Sent != 0 || result.Failed != 0 {
		t.Fatalf("breaker-open path: Sent=%d Failed=%d, want both zero", result.Sent, result.Failed)
	}
	if insertCalled {
		t.Fatal("breaker-open path reached insertMessage — gate did not short-circuit")
	}
}

func TestWarmupSender_SendOne_AllowsClosedBreaker(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 3,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	cb.RecordBounce("seed@gmail.com")

	keys := testDKIMKeys(t)
	insertCalled := false
	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := &WarmupSender{
		seedAddresses:      []string{"seed@gmail.com"},
		fromLocalParts:     []string{"scott"},
		relayDomain:        "smtp.atmos.email",
		operatorKeys:       keys,
		operatorDKIMDomain: "comail.at",
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com", DKIMKeys: keys}},
			}, nil
		},
		destinationBreaker: cb,
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			insertCalled = true
			return 1, nil
		},
		incrSendCount: func(ctx context.Context, did string) {},
		queue:         q,
	}

	result, err := w.SendOne(context.Background(), "did:plc:test", 0)
	if err != nil {
		t.Fatalf("want nil error, got %v", err)
	}
	if result.Sent != 1 {
		t.Fatalf("breaker-closed: Sent=%d, want 1", result.Sent)
	}
	if !insertCalled {
		t.Fatal("breaker-closed path should have called insertMessage")
	}
}

func TestWarmupSender_SendBatch_SkipsOpenDomains(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 1,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	// Trip both domains so the breaker skips all seeds before reaching
	// the DKIM DNS pre-flight check (which needs real DNS records).
	cb.RecordBounce("seed-gmail@gmail.com")
	cb.RecordBounce("seed-proton@proton.me")

	insertCalled := false
	w := &WarmupSender{
		seedAddresses:      []string{"seed-gmail@gmail.com", "seed-proton@proton.me"},
		fromLocalParts:     []string{"scott"},
		relayDomain:        "smtp.atmos.email",
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		destinationBreaker: cb,
		// Nil queue — if the breaker fails to gate, sendMessage panics
		// on nil, making the failure obvious.
		queue: nil,
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			insertCalled = true
			return 1, nil
		},
	}

	result, err := w.SendBatch(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("want nil error, got %v", err)
	}
	if result.Sent != 0 || result.Failed != 0 {
		t.Fatalf("all seeds breaker-open: Sent=%d Failed=%d, want both zero", result.Sent, result.Failed)
	}
	if insertCalled {
		t.Fatal("breaker-open path should not have reached insertMessage")
	}
}

func TestWarmupSender_SendOperatorBatch_SkipsOpenDomains(t *testing.T) {
	cb := NewDestinationCircuitBreaker(CircuitBreakerConfig{
		Threshold: 1,
		Window:    1 * time.Hour,
		Cooldown:  2 * time.Hour,
	})
	cb.RecordBounce("seed@terpmail.umd.edu")

	keys := testDKIMKeys(t)
	var sentTo []string
	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := &WarmupSender{
		seedAddresses:      []string{"seed@gmail.com", "seed@terpmail.umd.edu"},
		fromLocalParts:     []string{"scott"},
		relayDomain:        "smtp.atmos.email",
		operatorDKIMDomain: "comail.at",
		ownedSenderDomains: map[string]struct{}{"comail.at": {}},
		operatorKeys:       keys,
		destinationBreaker: cb,
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			sentTo = append(sentTo, to)
			return 1, nil
		},
		incrSendCount: func(ctx context.Context, did string) {},
		queue:         q,
	}

	result, err := w.SendOperatorBatch(context.Background())
	if err != nil {
		t.Fatalf("want nil error, got %v", err)
	}
	if result.Sent != 1 {
		t.Fatalf("expected 1 sent (gmail only), got %d", result.Sent)
	}
}
