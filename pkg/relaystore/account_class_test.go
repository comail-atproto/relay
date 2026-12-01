// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

func TestAccountClassDefaultsAndPersistsAcrossMemberReadPaths(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:enterpriseclass111111111"
	const domain = "enterprise-class.example"
	insertTestMemberWithDomain(t, s, did, domain)

	m, err := s.GetMember(ctx, did)
	if err != nil || m == nil {
		t.Fatalf("GetMember = %#v, %v", m, err)
	}
	if m.AccountClass != AccountClassStandard {
		t.Fatalf("default AccountClass = %q, want %q", m.AccountClass, AccountClassStandard)
	}

	if _, err := s.SetMemberAccountClassAudited(ctx, did, AccountClassEnterprise,
		"did:plc:operator", "atproto", "verified community"); err != nil {
		t.Fatalf("SetMemberAccountClassAudited: %v", err)
	}
	if m, _ = s.GetMember(ctx, did); m.AccountClass != AccountClassEnterprise {
		t.Errorf("GetMember AccountClass = %q, want %q", m.AccountClass, AccountClassEnterprise)
	}
	if m, _, err = s.GetMemberByDomain(ctx, domain); err != nil || m == nil || m.AccountClass != AccountClassEnterprise {
		t.Errorf("GetMemberByDomain AccountClass = %#v, %v; want enterprise", m, err)
	}
	list, err := s.ListMembersWithDomains(ctx)
	if err != nil {
		t.Fatalf("ListMembersWithDomains: %v", err)
	}
	for _, row := range list {
		if row.DID == did && row.AccountClass != AccountClassEnterprise {
			t.Errorf("list AccountClass = %q, want enterprise", row.AccountClass)
		}
	}
}

func TestGetMemberPolicyContextDoesNotDecryptProfilePII(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:policycontextnarrow1111"
	insertTestMemberWithDomain(t, s, did, "policy-context.example")
	if _, err := s.db.ExecContext(ctx, `
		UPDATE members
		SET contact_email = 'ENC:corrupt', pending_email = 'ENC:corrupt', deletion_contact_email = 'ENC:corrupt'
		WHERE did = ?`, did); err != nil {
		t.Fatalf("corrupt unrelated encrypted profile data: %v", err)
	}

	policy, err := s.GetMemberPolicyContext(ctx, did, "policy-context.example")
	if err != nil {
		t.Fatalf("GetMemberPolicyContext must ignore unrelated PII corruption: %v", err)
	}
	if policy.Status != StatusActive || policy.AccountClass != AccountClassStandard || policy.DeletionPending {
		t.Fatalf("policy context = %+v", policy)
	}
}

func TestGetMemberPolicyContextIncludesOnlyRequestedDomainPause(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:policycontextpause111"
	insertTestMemberWithDomain(t, s, did, "paused-policy-context.example")
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		DID: did, Domain: "active-policy-context.example", APIKeyHash: []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	if err := s.PauseDomain(ctx, "paused-policy-context.example", "test pause"); err != nil {
		t.Fatalf("PauseDomain: %v", err)
	}

	paused, err := s.GetMemberPolicyContext(ctx, did, "paused-policy-context.example")
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(paused): %v", err)
	}
	active, err := s.GetMemberPolicyContext(ctx, did, "active-policy-context.example")
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(active): %v", err)
	}
	if !paused.DomainOwned || !active.DomainOwned || !paused.DomainPaused || active.DomainPaused {
		t.Fatalf("paused=%+v active=%+v, want pause scoped to the event domain", paused, active)
	}
}

func TestGetMemberPolicyContextReportsCurrentDomainOwnership(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const ownerDID = "did:plc:policycontextowner111"
	const otherDID = "did:plc:policycontextother111"
	const domain = "owned-policy-context.example"
	insertTestMemberWithDomain(t, s, ownerDID, domain)
	insertTestMemberWithDomain(t, s, otherDID, "other-policy-context.example")

	owned, err := s.GetMemberPolicyContext(ctx, ownerDID, domain)
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(owner): %v", err)
	}
	missing, err := s.GetMemberPolicyContext(ctx, ownerDID, "missing-policy-context.example")
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(missing): %v", err)
	}
	otherOwner, err := s.GetMemberPolicyContext(ctx, otherDID, domain)
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(other owner): %v", err)
	}
	accountOnly, err := s.GetMemberPolicyContext(ctx, ownerDID, "")
	if err != nil {
		t.Fatalf("GetMemberPolicyContext(account only): %v", err)
	}

	if !owned.DomainOwned || missing.DomainOwned || otherOwner.DomainOwned || !accountOnly.DomainOwned {
		t.Fatalf("owned=%+v missing=%+v otherOwner=%+v accountOnly=%+v", owned, missing, otherOwner, accountOnly)
	}
}

func TestSetMemberAccountClassRejectsUnknownClass(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:enterpriseclass222222222"
	insertTestMemberWithDomain(t, s, did, "enterprise-class-invalid.example")

	for _, class := range []string{"", "Enterprise", "bypass-all", "agency"} {
		if _, err := s.SetMemberAccountClassAudited(ctx, did, class,
			"did:plc:operator", "atproto", "verified community"); err == nil {
			t.Errorf("SetMemberAccountClassAudited(%q) = nil error, want validation error", class)
		}
	}
}

func TestSetMemberAccountClassAuditedRollsBackWhenAuditFails(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:enterpriseclass333333333"
	insertTestMemberWithDomain(t, s, did, "enterprise-class-audit.example")
	if _, err := s.db.Exec(`CREATE TRIGGER fail_account_class_audit
		BEFORE INSERT ON member_review_notes
		WHEN NEW.action = 'account_class_set'
		BEGIN SELECT RAISE(FAIL, 'forced audit failure'); END`); err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}
	if _, err := s.SetMemberAccountClassAudited(ctx, did, AccountClassEnterprise,
		"did:plc:operator", "atproto", "verified community"); err == nil {
		t.Fatal("SetMemberAccountClassAudited = nil error, want audit failure")
	}
	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if m.AccountClass != AccountClassStandard {
		t.Errorf("AccountClass = %q after audit failure, want rollback to standard", m.AccountClass)
	}
	var actions int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM operator_action_audit WHERE target = ?`, did).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if actions != 0 {
		t.Errorf("operator actions = %d after rollback, want 0", actions)
	}
}
