// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDeleteMemberDomain_HappyPath(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:owner1"
	const domain = "owned.test"

	insertTestMemberWithDomain(t, s, did, domain)

	now := time.Now().UTC()
	if _, err := s.RecordSendTest(ctx, domain, "rx@example.com", "msg-1", now); err != nil {
		t.Fatalf("RecordSendTest: %v", err)
	}
	if err := s.CreatePendingEnrollment(ctx, &PendingEnrollment{
		Token:         "tok-orphan",
		DID:           did,
		Domain:        domain,
		ContactEmail:  "owner@owned.test",
		TermsAccepted: true,
		CreatedAt:     now,
		ExpiresAt:     now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreatePendingEnrollment: %v", err)
	}

	if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
		t.Fatalf("DeleteMemberDomain: %v", err)
	}

	md, err := s.GetMemberDomain(ctx, domain)
	if err != nil {
		t.Fatalf("GetMemberDomain after delete: %v", err)
	}
	if md != nil {
		t.Errorf("member_domains row still present after delete: %+v", md)
	}

	results, err := s.ListSendTestResults(ctx, domain, 0)
	if err != nil {
		t.Fatalf("ListSendTestResults: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("send_test_results not cleaned up: %d rows remain", len(results))
	}

	p, err := s.GetPendingEnrollment(ctx, "tok-orphan")
	if err != nil {
		t.Fatalf("GetPendingEnrollment: %v", err)
	}
	if p != nil {
		t.Errorf("pending_enrollments row not cleaned up: %+v", p)
	}

	m, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatal("member row was deleted; should be preserved")
	}
}

func TestDeleteMemberDomain_Idempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:owner2"
	const domain = "gone.test"

	insertTestMemberWithDomain(t, s, did, domain)

	if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
		t.Fatalf("first DeleteMemberDomain: %v", err)
	}
	if err := s.DeleteMemberDomain(ctx, did, domain); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("second DeleteMemberDomain err = %v, want ErrDomainNotFound", err)
	}

	if err := s.DeleteMemberDomain(ctx, did, "never-existed.test"); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("unknown-domain DeleteMemberDomain err = %v, want ErrDomainNotFound", err)
	}
}

// Other accounts' domains must return the same sentinel as absent domains
// without deleting the row. This prevents ownership enumeration.
func TestDeleteMemberDomain_CrossDIDPreservesRow(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const ownerDID = "did:plc:owner3"
	const attackerDID = "did:plc:attacker3"
	const domain = "victim.test"

	insertTestMemberWithDomain(t, s, ownerDID, domain)

	// Use an existing account to exercise ownership checking, not absence.
	if err := s.InsertMember(ctx, &Member{
		DID:         attackerDID,
		Status:      StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember attacker: %v", err)
	}

	if err := s.DeleteMemberDomain(ctx, attackerDID, domain); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("cross-DID DeleteMemberDomain err = %v, want ErrDomainNotFound", err)
	}

	md, err := s.GetMemberDomain(ctx, domain)
	if err != nil {
		t.Fatalf("GetMemberDomain after cross-DID attempt: %v", err)
	}
	if md == nil {
		t.Fatal("cross-DID call deleted the row; data loss")
	}
	if md.DID != ownerDID {
		t.Errorf("ownership changed after cross-DID call: did=%q want=%q", md.DID, ownerDID)
	}
}

func TestDeleteMemberDomain_OtherDomainsUntouched(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const did = "did:plc:owner4"

	insertTestMemberWithDomain(t, s, did, "first.test")

	if err := s.InsertMemberDomain(context.Background(), &MemberDomain{
		Domain:       "second.test",
		DID:          did,
		APIKeyHash:   []byte("hash2"),
		DKIMRSAPriv:  []byte("rsa2"),
		DKIMEdPriv:   []byte("ed2"),
		DKIMSelector: "sel2",
		CreatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMemberDomain second.test: %v", err)
	}

	if err := s.DeleteMemberDomain(ctx, did, "first.test"); err != nil {
		t.Fatalf("DeleteMemberDomain: %v", err)
	}

	if md, _ := s.GetMemberDomain(ctx, "first.test"); md != nil {
		t.Errorf("first.test row should be gone, got %+v", md)
	}
	if md, _ := s.GetMemberDomain(ctx, "second.test"); md == nil {
		t.Error("second.test row was deleted; only target domain should be removed")
	}
}
