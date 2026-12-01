// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"errors"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// fakeEnforcerStore is an in-memory EnforcerStore that records the last
// SetMemberMailHold call so the test can assert on did/source/reason
// without a real SQLite handle. Optionally returns a sticky error to
// drive the wrapped-error path.
type fakeEnforcerStore struct {
	called    bool
	gotDID    string
	gotSource string
	gotReas   string
	wantErr   error
	calls     int
}

func (f *fakeEnforcerStore) SetMemberMailHold(_ context.Context, did, source, reason string) error {
	f.called = true
	f.calls++
	f.gotDID = did
	f.gotSource = source
	f.gotReas = reason
	return f.wantErr
}

func TestApplyEnforcement_DisabledIsNoOp(t *testing.T) {
	store := &fakeEnforcerStore{}
	action, err := ApplyEnforcement(context.Background(), store,
		"did:plc:any", TierGreen, TierRed, "bounce_surge", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if action != "skipped:disabled" {
		t.Errorf("action = %q, want skipped:disabled", action)
	}
	if store.called {
		t.Error("SetMemberMailHold was called with enforcement disabled")
	}
}

func TestApplyEnforcement_RedSuspends(t *testing.T) {
	store := &fakeEnforcerStore{}
	did := "did:plc:redaaaaaaaaaa"
	action, err := ApplyEnforcement(context.Background(), store,
		did, TierOrange, TierRed, "bounce_surge", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if action != "suspended" {
		t.Errorf("action = %q, want suspended", action)
	}
	if !store.called {
		t.Fatal("SetMemberMailHold was not called")
	}
	if store.gotDID != did {
		t.Errorf("did = %q, want %q", store.gotDID, did)
	}
	if store.gotSource != relaystore.MailHoldSentinel {
		t.Errorf("source = %q, want %q", store.gotSource, relaystore.MailHoldSentinel)
	}
	wantReason := SentinelSuspendReasonPrefix + "bounce_surge"
	if store.gotReas != wantReason {
		t.Errorf("reason = %q, want %q", store.gotReas, wantReason)
	}
}

func TestApplyEnforcement_NonRedSkips(t *testing.T) {
	cases := []struct {
		name string
		tier string
	}{
		{"orange", TierOrange},
		{"yellow", TierYellow},
		{"green", TierGreen},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeEnforcerStore{}
			action, err := ApplyEnforcement(context.Background(), store,
				"did:plc:x", TierGreen, tc.tier, "any_rule", true)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if action != "skipped:not-applicable" {
				t.Errorf("action = %q, want skipped:not-applicable", action)
			}
			if store.called {
				t.Errorf("SetMemberMailHold was called for non-red tier %s", tc.tier)
			}
		})
	}
}

func TestApplyEnforcement_StoreErrorIsWrapped(t *testing.T) {
	sentinelErr := errors.New("simulated DB failure")
	store := &fakeEnforcerStore{wantErr: sentinelErr}
	_, err := ApplyEnforcement(context.Background(), store,
		"did:plc:err", TierOrange, TierRed, "complaint_surge", true)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, sentinelErr) {
		t.Errorf("err = %v, want wrapped %v", err, sentinelErr)
	}
}

func TestApplyEnforcement_ReasonFormatIncludesRule(t *testing.T) {
	store := &fakeEnforcerStore{}
	_, err := ApplyEnforcement(context.Background(), store,
		"did:plc:rule", TierOrange, TierRed, "list_washing", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "sentinel:red:list_washing"
	if store.gotReas != want {
		t.Errorf("reason = %q, want %q", store.gotReas, want)
	}
}

func TestApplyEnforcement_EmptyRuleStillProducesValidPrefix(t *testing.T) {
	store := &fakeEnforcerStore{}
	_, err := ApplyEnforcement(context.Background(), store,
		"did:plc:empty", TierOrange, TierRed, "", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Keep the reason identifiable if the rule name was lost upstream.
	if len(store.gotReas) < len("sentinel:") || store.gotReas[:9] != "sentinel:" {
		t.Errorf("reason = %q, must start with sentinel:", store.gotReas)
	}
}
