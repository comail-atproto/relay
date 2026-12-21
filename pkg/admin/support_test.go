// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestSupportPoliciesDoNotGrantSenderTrust(t *testing.T) {
	s, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := relaystoretest.InsertMember(t.Context(), s, &relaystore.Member{DID: "did:plc:support", Status: relaystore.StatusActive, Plan: "agency", AccountClass: "standard", HourlyLimit: 50, DailyLimit: 500}); err != nil {
		t.Fatal(err)
	}
	a := New(s, "test", "example.test")
	base := a.MemberSupport(t.Context(), "did:plc:support")
	if base.Tier != "community" || base.ResponseTargetMinutes != 0 || base.URL != "mailto:postmaster@atmos.email" {
		t.Fatalf("invented paid support promise: %+v", base)
	}
	if err := a.SetSupportPolicies([]relaystore.SupportPolicy{{Tier: "configured", URL: "https://support.example.test", ResponseTargetMinutes: 60, EscalationChannel: "support-team"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.AssignSupportTier(t.Context(), "did:plc:support", "configured", "operator", "agreed support policy"); err != nil {
		t.Fatal(err)
	}
	got := a.MemberSupport(t.Context(), "did:plc:support")
	if got.Tier != "configured" || got.ResponseTargetMinutes != 60 {
		t.Fatalf("configured policy lost: %+v", got)
	}
	m, err := s.GetMember(t.Context(), "did:plc:support")
	if err != nil || m.AccountClass != "standard" || m.Plan != "agency" || m.HourlyLimit != 50 {
		t.Fatalf("support changed safety or billing: %+v, %v", m, err)
	}
	if err := a.AssignSupportTier(t.Context(), "did:plc:support", "unknown", "operator", "test"); err == nil {
		t.Fatal("unconfigured tier accepted")
	}
	if err := a.SetSupportPolicies([]relaystore.SupportPolicy{{Tier: "unsafe", URL: "javascript:alert(1)"}}); err == nil {
		t.Fatal("unsafe support link accepted")
	}
}

func TestRemovedSupportPolicyDropsResponsePromise(t *testing.T) {
	s, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = relaystoretest.InsertMember(t.Context(), s, &relaystore.Member{DID: "did:plc:support", Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	a := New(s, "test", "example.test")
	if err = a.SetSupportPolicies([]relaystore.SupportPolicy{{Tier: "configured", ResponseTargetMinutes: 60}}); err != nil {
		t.Fatal(err)
	}
	if err = a.AssignSupportTier(t.Context(), "did:plc:support", "configured", "operator", "test policy"); err != nil {
		t.Fatal(err)
	}
	if err = a.SetSupportPolicies(nil); err != nil {
		t.Fatal(err)
	}
	got := a.MemberSupport(t.Context(), "did:plc:support")
	if got.Tier != "community" || got.ResponseTargetMinutes != 0 {
		t.Fatalf("removed promise retained: %+v", got)
	}
	status := a.MemberSendingSafety(t.Context(), "did:plc:support")
	if status.Support.Tier != "community" || !status.SendingAllowed || status.RecoveryMode != "none" {
		t.Fatalf("effective support/safety = %+v", status)
	}
}
