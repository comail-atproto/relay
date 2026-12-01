// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// TestWarmupSender_SendOne_SkipsPausedDomain pins the chainlink #419
// gate: when domainPauseCheck reports paused=true, SendOne returns an
// empty result with no error and does not touch the queue.
func TestWarmupSender_SendOne_SkipsPausedDomain(t *testing.T) {
	sendMessageCalled := false
	w := &WarmupSender{
		seedAddresses:      []string{"seed@example.test"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID: did,
				Domains: []DomainInfo{
					{Domain: "operator.example.com", DKIMKeys: nil},
				},
			}, nil
		},
		domainPauseCheck: func(ctx context.Context, domain string) (bool, string, error) {
			if domain != "operator.example.com" {
				t.Errorf("pause check called with %q, want operator.example.com", domain)
			}
			return true, "bounce rate over threshold", nil
		},
		// Intentionally nil queue/insertMessage/etc. — paused-path must
		// not reach send, so these never fire. If they do, the test will
		// nil-pointer-panic and fail loudly.
		queue: nil,
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			sendMessageCalled = true
			return 0, nil
		},
	}

	result, err := w.SendOne(context.Background(), "did:plc:paused", 0)
	if err != nil {
		t.Fatalf("SendOne on paused domain: want nil error, got %v", err)
	}
	if result == nil {
		t.Fatalf("SendOne returned nil result")
	}
	if result.Sent != 0 || result.Failed != 0 {
		t.Fatalf("SendOne paused: Sent=%d Failed=%d, want both zero", result.Sent, result.Failed)
	}
	if sendMessageCalled {
		t.Fatal("paused-path reached insertMessage; gate did not short-circuit")
	}
}

// TestWarmupSender_SendOne_PauseCheckErrorIsLogged ensures a transient
// pause-lookup failure does NOT block the send — the gate fails open
// so a store hiccup can't silently halt the warmup dripper. The
// active auto-pause evaluator is the layer
// that catches real reputation problems, not this gate.
func TestWarmupSender_SendOne_PauseCheckErrorAllowsSend(t *testing.T) {
	// We can't easily exercise the full send path without a Queue, so
	// just confirm the gate did NOT short-circuit by checking that the
	// recipient-index guard returns its normal "index out of range"
	// error when we pass an invalid index AFTER the pause check should
	// have run. If the gate erroneously fail-closed on an error from
	// the pause check, SendOne would return a nil result with nil error
	// (the pause-paused-true short-circuit path), which is the bug we
	// guard against here.
	w := &WarmupSender{
		seedAddresses:      []string{"seed@example.test"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		domainPauseCheck: func(ctx context.Context, domain string) (bool, string, error) {
			return false, "", errors.New("simulated DB hiccup")
		},
	}

	// Pass a valid recipientIdx (0) so we proceed past the bounds check.
	// With queue=nil the actual send will panic — recover and check that
	// we did NOT short-circuit on the pause error. The expectation: the
	// gate logged-and-continued, so execution reaches the send path.
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic from nil queue (proves we proceeded past the pause gate)")
		}
	}()
	_, _ = w.SendOne(context.Background(), "did:plc:transient", 0)
}

// TestWarmupSender_SendOne_NoPauseChecker preserves the legacy behavior
// for callers that don't supply a pause-check callback: SendOne behaves
// exactly as it did before #419. We assert it does NOT short-circuit on
// an unset callback (same panic-on-nil-queue contract as the
// error-case above).
func TestWarmupSender_SendOne_NoPauseCheckerPreservesLegacyPath(t *testing.T) {
	w := &WarmupSender{
		seedAddresses:      []string{"seed@example.test"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		// domainPauseCheck deliberately nil — legacy caller path.
	}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic from nil queue (proves we proceeded past the absent pause gate)")
		}
	}()
	_, _ = w.SendOne(context.Background(), "did:plc:legacy", 0)
}

// --- chainlink #433 phase 1: send-test gate (warmup_eligible) ---------

// TestWarmupSender_SendOne_SkipsIneligibleDomain pins the #433 phase 1
// gate: when warmupEligibilityCheck reports eligible=false, SendOne
// returns an empty result with no error and never touches the queue.
func TestWarmupSender_SendOne_SkipsIneligibleDomain(t *testing.T) {
	sendMessageCalled := false
	w := &WarmupSender{
		seedAddresses:      []string{"seed@example.test"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		warmupEligibilityCheck: func(ctx context.Context, domain string) (bool, error) {
			if domain != "operator.example.com" {
				t.Errorf("eligibility check called with %q, want operator.example.com", domain)
			}
			return false, nil
		},
		insertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			sendMessageCalled = true
			return 0, nil
		},
	}

	result, err := w.SendOne(context.Background(), "did:plc:notyet", 0)
	if err != nil {
		t.Fatalf("SendOne on ineligible domain: want nil error, got %v", err)
	}
	if result == nil {
		t.Fatalf("SendOne returned nil result")
	}
	if result.Sent != 0 || result.Failed != 0 {
		t.Fatalf("SendOne ineligible: Sent=%d Failed=%d, want both zero", result.Sent, result.Failed)
	}
	if sendMessageCalled {
		t.Fatal("ineligible-path reached insertMessage; gate did not short-circuit")
	}
}

// TestWarmupSender_SendOne_EligibilityCheckErrorAllowsSend ensures a
// transient eligibility-lookup failure does NOT block the send — same
// fail-open semantics as the pause gate. A store hiccup must not
// silently halt the warmup dripper.
func TestWarmupSender_SendOne_EligibilityCheckErrorAllowsSend(t *testing.T) {
	w := &WarmupSender{
		seedAddresses:      []string{"seed@example.test"},
		fromLocalParts:     []string{"scott"},
		ownedSenderDomains: map[string]struct{}{"operator.example.com": {}},
		memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: "operator.example.com"}},
			}, nil
		},
		warmupEligibilityCheck: func(ctx context.Context, domain string) (bool, error) {
			return false, errors.New("simulated DB hiccup")
		},
	}

	// Same pattern as pause-check-error test: pass valid recipientIdx,
	// expect panic from nil queue because we proceeded past the gate.
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic from nil queue (proves we proceeded past the eligibility gate on error)")
		}
	}()
	_, _ = w.SendOne(context.Background(), "did:plc:transient", 0)
}

func TestWarmupSender_AllMemberLanesHonorSafetyPolicy(t *testing.T) {
	blocked := errors.New("osprey policy blocks sending")
	newSender := func() *WarmupSender {
		return &WarmupSender{
			seedAddresses:      []string{"seed@example.test"},
			fromLocalParts:     []string{"scott"},
			ownedSenderDomains: map[string]struct{}{"forum.example": {}},
			memberLookup: func(_ context.Context, did string) (*MemberWithDomains, error) {
				return &MemberWithDomains{
					DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise,
					Domains: []DomainInfo{{Domain: "forum.example"}},
				}, nil
			},
			safetyPolicyCheck: func(_ context.Context, did, domain string) error {
				if did == "" || domain != "forum.example" {
					t.Fatalf("safety check got did=%q domain=%q", did, domain)
				}
				return blocked
			},
		}
	}

	tests := []struct {
		name string
		run  func(*WarmupSender) error
	}{
		{name: "scheduled warmup", run: func(w *WarmupSender) error { _, err := w.SendOne(context.Background(), "did:plc:forum", 0); return err }},
		{name: "manual warmup batch", run: func(w *WarmupSender) error { _, err := w.SendBatch(context.Background(), "did:plc:forum"); return err }},
		{name: "dashboard test send", run: func(w *WarmupSender) error {
			_, err := w.SendTestEmail(context.Background(), "did:plc:forum", "forum.example", "admin@example.test")
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.run(newSender()); !errors.Is(err, blocked) {
				t.Fatalf("error = %v, want safety policy block", err)
			}
		})
	}
}
