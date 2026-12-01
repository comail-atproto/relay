// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"errors"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

const sendTestGateTestDID = "did:plc:sendtestgate2345abcdefghi"

// newSendTestGateAPI leaves warmup nil to verify that suspended/pending
// status errors take precedence over missing deployment configuration.
func newSendTestGateAPI(t *testing.T) (*API, *relaystore.Store) {
	t.Helper()
	store := preparedAdminStore(t)

	if err := relaystoretest.EnrollMember(t.Context(), store, &relaystore.Member{
		DID:         sendTestGateTestDID,
		Status:      relaystore.StatusActive,
		Plan:        "business",
		HourlyLimit: 100,
		DailyLimit:  1000,
	}, &relaystore.MemberDomain{
		DID:          sendTestGateTestDID,
		Domain:       "gate.example.test",
		APIKeyHash:   []byte("not-a-real-hash-but-non-null-for-the-constraint"),
		DKIMRSAPriv:  []byte("not-a-real-rsa-key-but-non-null-for-the-constraint"),
		DKIMEdPriv:   []byte("not-a-real-ed-key-but-non-null-for-the-constraint"),
		DKIMSelector: "atmos20260101",
	}); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}

	return New(store, "test-token", "gate.example.test"), store
}

func TestSendTestEmail_SuspendedMember_BlockedWithSentinel(t *testing.T) {
	api, store := newSendTestGateAPI(t)

	if err := relaystoretest.UpdateMemberStatus(t.Context(), store, sendTestGateTestDID, relaystore.StatusSuspended, "operator-test"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}

	err := api.SendTestEmail(context.Background(), sendTestGateTestDID, "gate.example.test", "alice@example.test")
	if err == nil {
		t.Fatal("SendTestEmail returned nil for suspended member — gate didn't fire")
	}
	if !errors.Is(err, ErrMemberSuspendedTestSend) {
		t.Fatalf("err = %v, want errors.Is ErrMemberSuspendedTestSend (so HTTP handler can map to 403)", err)
	}
}

func TestSendTestEmail_PendingMember_BlockedWithSentinel(t *testing.T) {
	api, store := newSendTestGateAPI(t)

	if err := relaystoretest.UpdateMemberStatus(t.Context(), store, sendTestGateTestDID, relaystore.StatusPending, "review-hold"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}

	err := api.SendTestEmail(context.Background(), sendTestGateTestDID, "gate.example.test", "alice@example.test")
	if err == nil {
		t.Fatal("SendTestEmail returned nil for pending member — gate didn't fire")
	}
	if !errors.Is(err, ErrMemberPendingTestSend) {
		t.Fatalf("err = %v, want errors.Is ErrMemberPendingTestSend", err)
	}
}

// Active members reach the warmup configuration check without a status error.
func TestSendTestEmail_ActiveMember_FallsThrough(t *testing.T) {
	api, _ := newSendTestGateAPI(t)

	err := api.SendTestEmail(context.Background(), sendTestGateTestDID, "gate.example.test", "alice@example.test")
	if err == nil {
		t.Fatal("expected warmup-not-configured error for active member with no warmup wired, got nil")
	}
	if errors.Is(err, ErrMemberSuspendedTestSend) || errors.Is(err, ErrMemberPendingTestSend) {
		t.Fatalf("active member tripped a status sentinel (%v) — gate is too wide", err)
	}
}
