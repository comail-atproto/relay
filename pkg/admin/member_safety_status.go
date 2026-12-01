// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// safetyPolicyFetch reads one DID's Osprey policy. Nil means no Osprey
// enforcer is wired, so only the relay-owned account state applies.
type safetyPolicyFetch func(ctx context.Context, did string) (*relay.LabelPolicy, error)

// cachedSafetyPolicyProvider is the TTL-cached policy read SMTP submission
// uses at MAIL FROM. *relay.OspreyEnforcer implements it.
type cachedSafetyPolicyProvider interface {
	GetPolicy(ctx context.Context, did string) (*relay.LabelPolicy, error)
}

// Console copy for reasons whose /member/status prose comes from an operator
// note or an enforcer string that names internal Osprey labels.
const (
	consoleReasonAccountSuspended = "The account has been suspended and cannot submit email."
	consoleReasonOspreySuspended  = "Comail's automated safety checks have paused sending for this account."
	consoleReasonOspreySpray      = "Comail's automated safety checks have paused sending for this account after mail went to an unusual number of different recipient domains."
)

// MemberSendingSafety reports the effective account-level sending decision
// for the builder console. It is the same decision
// /member/status reports as "safety", with two differences:
//
//   - The Osprey policy comes from the TTL-cached read SMTP uses at MAIL FROM
//     when the provider offers one, because console pages load on every view
//     and must not become an unbounded source of cache-bypassing queries.
//   - Reason never carries an operator's suspend note or the enforcer's
//     internal label string; those reason codes get fixed plain-language copy.
//
// It returns nil when the receiver is nil or did is the empty string.
func (a *API) MemberSendingSafety(ctx context.Context, did string) *MemberSafetyStatus {
	if a == nil || did == "" {
		return nil
	}
	var fetch safetyPolicyFetch
	if a.safetyPolicyProvider != nil {
		fetch = a.safetyPolicyProvider.GetPolicyAuthoritative
		if cached, ok := a.safetyPolicyProvider.(cachedSafetyPolicyProvider); ok {
			fetch = cached.GetPolicy
		}
	}
	status, _ := a.evaluateMemberSafety(ctx, did, fetch)
	if status == nil {
		return nil
	}
	switch {
	case status.ReasonCode == "account_suspended":
		status.Reason = consoleReasonAccountSuspended
	case status.ReasonCode == "osprey_auto_suspended":
		status.Reason = consoleReasonOspreySuspended
	case status.ReasonCode == "osprey_domain_spray_suspended" && !status.SendingAllowed:
		status.Reason = consoleReasonOspreySpray
	}
	return status
}

// evaluateMemberSafety computes the effective send gate after account-class
// exceptions, in the order SMTP submission applies it. The returned policy
// context is the relay-owned snapshot the decision used, or nil when it could
// not be loaded.
func (a *API) evaluateMemberSafety(ctx context.Context, did string, fetch safetyPolicyFetch) (*MemberSafetyStatus, *relaystore.MemberPolicyContext) {
	if a.store == nil {
		return &MemberSafetyStatus{
			State: "unavailable", SendingAllowed: false, Temporary: true,
			ReasonCode: "account_state_unavailable",
			Reason:     "The account safety state is temporarily unavailable; submissions are deferred.",
			Source:     "relay", HourlyLimitMultiplier: 1,
		}, nil
	}
	// Query the live Osprey authority first. The relay-owned status, deletion,
	// and AccountClass snapshot is deliberately loaded afterwards so a change
	// made while the network request is in flight cannot yield a stale
	// sending_allowed=true response.
	var policy *relay.LabelPolicy
	var ospreyErr error
	policyEnforced := fetch != nil
	if policyEnforced {
		policy, ospreyErr = fetch(ctx, did)
	}

	policyContext, err := a.store.GetMemberPolicyContext(ctx, did, "")
	if err != nil {
		return &MemberSafetyStatus{
			State: "unavailable", SendingAllowed: false, Temporary: true,
			ReasonCode: "account_state_unavailable",
			Reason:     "The account safety state is temporarily unavailable; submissions are deferred.",
			Source:     "relay", HourlyLimitMultiplier: 1,
		}, nil
	}

	if policyContext.DeletionPending {
		return &MemberSafetyStatus{
			State: "blocked", SendingAllowed: false,
			ReasonCode: "account_pending_deletion",
			Reason:     "The account is pending deletion and cannot submit email.",
			Source:     "relay", HourlyLimitMultiplier: 1,
		}, policyContext
	}
	// SMTP AUTH rejects any non-active relay account before consulting
	// Osprey. Reflect that ordering here so sending_allowed means the
	// effective account-level gate, not merely the Osprey slice of it.
	if policyContext.Status != relaystore.StatusActive {
		reasonCode := "account_not_active"
		reason := "The account is not active and cannot submit email."
		if policyContext.Status == relaystore.StatusSuspended {
			reasonCode = "account_suspended"
			reason = policyContext.SuspendReason
			if reason == "" {
				reason = consoleReasonAccountSuspended
			}
		}
		return &MemberSafetyStatus{
			State: "blocked", SendingAllowed: false,
			ReasonCode: reasonCode, Reason: reason, Source: "relay",
			HourlyLimitMultiplier: 1,
		}, policyContext
	}
	if !policyEnforced {
		return &MemberSafetyStatus{
			State: "clear", SendingAllowed: true, Source: "relay",
			HourlyLimitMultiplier: 1,
		}, policyContext
	}
	if ospreyErr != nil {
		return &MemberSafetyStatus{
			State: "unavailable", SendingAllowed: false, Temporary: true,
			ReasonCode: "osprey_unavailable",
			Reason:     "The safety service is temporarily unavailable; submissions are deferred.",
			Source:     "osprey", HourlyLimitMultiplier: 1,
		}, policyContext
	}
	if policy == nil {
		policy = &relay.LabelPolicy{HourlyLimitMultiplier: 1}
	}
	multiplier := policy.HourlyLimitMultiplier
	if multiplier == 0 {
		multiplier = 1
	}
	status := &MemberSafetyStatus{
		State: "clear", SendingAllowed: true, Source: "osprey",
		HourlyLimitMultiplier: multiplier, SkipWarming: policy.SkipWarming,
	}
	if relay.PolicyBlocksAccount(policy, policyContext.AccountClass) {
		status.State = "blocked"
		status.SendingAllowed = false
		status.Reason = policy.SuspendReason
		if policy.Suspended {
			status.ReasonCode = "osprey_auto_suspended"
		} else {
			status.ReasonCode = "osprey_domain_spray_suspended"
		}
		return status, policyContext
	}
	if policy.DomainSpraySuspended && policyContext.AccountClass == relaystore.AccountClassEnterprise {
		status.ReasonCode = "osprey_domain_spray_suspended"
		status.Reason = "The domain-spray policy is active, but the enterprise exception keeps sending available."
	}
	if multiplier < 1 {
		status.State = "throttled"
		status.ReasonCode = "osprey_burst_warming"
		status.Reason = "A temporary safety policy has reduced the effective hourly limit."
	}
	return status, policyContext
}
