// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
)

// MemberPolicyContext is the non-PII account state needed to describe the
// effective sending gate after an Osprey label mutation.
type MemberPolicyContext struct {
	Status          string
	SuspendReason   string
	AccountClass    string
	DeletionPending bool
	DomainOwned     bool
	DomainPaused    bool
	SendCount       int64
}

// GetMemberPolicyContext deliberately avoids contact addresses and other
// encrypted profile fields. A corrupt unrelated value must not pin the Osprey
// Kafka partition and prevent later safety events from being acknowledged.
func (s *Store) GetMemberPolicyContext(ctx context.Context, did, domain string) (*MemberPolicyContext, error) {
	var policy MemberPolicyContext
	const domainFilter = " AND d.deletion_operation_id = ''"
	if err := s.accountsDB.QueryRowContext(ctx,
		`SELECT m.status, m.suspend_reason, m.account_class, `+memberDeletionCondition+`,
		        CASE WHEN ? = '' THEN 1 ELSE EXISTS(
		            SELECT 1 FROM member_domains d WHERE d.did = m.did AND d.domain = ?`+domainFilter+`
		        ) END FROM members m WHERE m.did = ?`, domain, domain, did,
	).Scan(&policy.Status, &policy.SuspendReason, &policy.AccountClass, &policy.DeletionPending, &policy.DomainOwned); err != nil {
		return nil, err
	}
	mail, err := s.readEffectiveMemberMailState(ctx, s.accountsDB, s.db, did)
	if err != nil {
		return nil, err
	}
	policy.Status, policy.SuspendReason = mail.statusAndReason(policy.Status, policy.SuspendReason)
	policy.SendCount = mail.sendCount
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM domain_mail_state
		WHERE member_did = ? AND domain = ? AND paused_at != '')`, did, domain).Scan(&policy.DomainPaused); err != nil {
		return nil, err
	}
	accountClass, err := normalizedAccountClass(policy.AccountClass)
	if err != nil {
		return nil, fmt.Errorf("read member policy context: %w", err)
	}
	policy.AccountClass = accountClass
	return &policy, nil
}
