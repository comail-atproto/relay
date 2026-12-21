// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Stable member-health reason codes. These are API contract values: webhook
// consumers should branch on them instead of parsing human-readable text.
const (
	ReasonAccountSuspended         = "account_suspended"
	ReasonAccountReactivated       = "account_reactivated"
	ReasonDomainPaused             = "domain_paused"
	ReasonDomainUnpaused           = "domain_unpaused"
	ReasonDomainVerified           = "domain_verified"
	ReasonOspreyAutoSuspended      = "osprey_auto_suspended"
	ReasonOspreyDomainSpray        = "osprey_domain_spray_suspended"
	ReasonOspreyContentSpray       = "osprey_content_spray_extreme"
	ReasonOspreyBurstWarming       = "osprey_burst_warming"
	ReasonOspreyHighlyTrusted      = "osprey_highly_trusted"
	ReasonOspreyUnavailable        = "osprey_unavailable"
	ReasonRateLimit                = "rate_limit"
	ReasonDKIMDNSMismatch          = "dkim_dns_mismatch"
	ReasonLabelUnavailable         = "label_unavailable"
	ReasonLabelDenied              = "label_denied"
	ReasonDomainControlInvalid     = "domain_control_invalid"
	ReasonDomainControlUnavailable = "domain_control_unavailable"
)

// SubmissionGate describes one class of send-path denial. Temporary gates are
// emitted as submission.throttled; permanent/policy gates as
// submission.rejected. Payloads intentionally exclude recipients and message
// content.
type SubmissionGate struct {
	MemberDID   string
	Domain      string
	ReasonCode  string
	Temporary   bool
	Summary     string
	Remediation string
}

// MemberHealthNotifier translates authoritative state/policy/send-gate
// decisions into the existing persistent member-webhook outbox.
type MemberHealthNotifier struct {
	emitter *Emitter
	now     func() time.Time
}

func NewMemberHealthNotifier(emitter *Emitter, opts ...Option) *MemberHealthNotifier {
	d := &Dispatcher{now: func() time.Time { return time.Now().UTC() }}
	for _, opt := range opts {
		opt(d)
	}
	return &MemberHealthNotifier{emitter: emitter, now: d.now}
}

func (n *MemberHealthNotifier) NotifyMemberStatusTransition(ctx context.Context, tx *sql.Tx, transition relaystore.MemberStatusTransition) error {
	if n == nil || n.emitter == nil {
		return fmt.Errorf("member health notifier is not configured")
	}
	var eventType, reasonCode, summary string
	switch {
	case transition.CurrentStatus == relaystore.StatusSuspended:
		eventType = relaystore.WebhookEventAccountSuspended
		reasonCode = ReasonAccountSuspended
		summary = "Your Comail account has been suspended."
	case transition.PreviousStatus == relaystore.StatusSuspended && transition.CurrentStatus == relaystore.StatusActive:
		eventType = relaystore.WebhookEventAccountReactivated
		reasonCode = ReasonAccountReactivated
		summary = "Your Comail account has been reactivated."
	default:
		return nil
	}
	now := n.now().UTC()
	key := fmt.Sprintf("account:%s:%s:%d", transition.PreviousStatus, transition.CurrentStatus, now.UnixNano())
	if transition.AccountEffectID > 0 {
		key = fmt.Sprintf("account-effect:%d", transition.AccountEffectID)
	}
	_, err := n.emitter.EmitTx(ctx, tx, transition.MemberDID, "", eventType, key,
		map[string]any{
			"reasonCode":     reasonCode,
			"previousStatus": transition.PreviousStatus,
			"currentStatus":  transition.CurrentStatus,
			"reason":         transition.Reason,
			"summary":        summary,
		})
	return err
}

func (n *MemberHealthNotifier) NotifyDomainPauseTransition(ctx context.Context, tx *sql.Tx, transition relaystore.DomainPauseTransition) error {
	if n == nil || n.emitter == nil {
		return fmt.Errorf("member health notifier is not configured")
	}
	eventType := relaystore.WebhookEventDomainUnpaused
	reasonCode := ReasonDomainUnpaused
	summary := "The domain pause has been cleared. Other account or safety gates may still apply."
	if transition.Paused {
		eventType = relaystore.WebhookEventDomainPaused
		reasonCode = ReasonDomainPaused
		summary = "Sending has been paused for this domain to protect deliverability."
	}
	now := n.now().UTC()
	_, err := n.emitter.EmitTx(ctx, tx, transition.MemberDID, transition.Domain, eventType,
		fmt.Sprintf("domain:%s:%t:%d", transition.Domain, transition.Paused, now.UnixNano()),
		map[string]any{
			"reasonCode": reasonCode,
			"paused":     transition.Paused,
			"reason":     transition.Reason,
			"summary":    summary,
		})
	return err
}

// The store discovers the push side of domain.verified by type assertion, so
// pin the implementation at compile time.
var _ relaystore.DomainVerificationNotifier = (*MemberHealthNotifier)(nil)

// NotifyDomainVerified enqueues the domain.verified outbox rows inside the
// enrollment transaction (relaystore.EnrollVerifiedMember). The idempotency
// key is the pull-side relay_events id, which is unique per verification
// crossing, and data.eventId carries the same id in its public "evt_<id>"
// form so a consumer can reconcile push deliveries with GET /v1/events.
//
// The payload carries only the member's own domain and timestamps: no DKIM
// material, API key, contact address or recipient data.
func (n *MemberHealthNotifier) NotifyDomainVerified(ctx context.Context, tx *sql.Tx, transition relaystore.DomainVerifiedTransition) error {
	if n == nil || n.emitter == nil {
		return fmt.Errorf("member health notifier is not configured")
	}
	_, err := n.emitter.EmitTx(ctx, tx, transition.MemberDID, transition.Domain, relaystore.WebhookEventDomainVerified,
		fmt.Sprintf("domain-verified:%d", transition.EventID),
		map[string]any{
			"reasonCode": ReasonDomainVerified,
			"domain":     transition.Domain,
			"eventId":    fmt.Sprintf("evt_%d", transition.EventID),
			"verifiedAt": transition.VerifiedAt.UTC().Format(time.RFC3339),
			"summary":    "Domain control has been verified for this domain.",
		})
	return err
}

func (n *MemberHealthNotifier) NotifyPolicyTransition(ctx context.Context, transition relay.PolicyTransition) error {
	if n == nil || n.emitter == nil || transition.MemberDID == "" {
		return fmt.Errorf("member health notifier is not configured")
	}
	reasonCode, effect, remediation := policyNotificationDetails(transition)
	if reasonCode == "" {
		return nil
	}
	eventType := relaystore.WebhookEventPolicyCleared
	if transition.Active {
		eventType = relaystore.WebhookEventPolicyApplied
	}
	_, err := n.emitter.EmitStrict(ctx, transition.MemberDID, transition.Domain, eventType, transition.SourceID,
		map[string]any{
			"reasonCode":            reasonCode,
			"sourceLabel":           transition.Label,
			"active":                transition.Active,
			"sendingBlocked":        transition.SendingBlocked,
			"policyStateKnown":      transition.PolicyStateKnown,
			"policyEnforced":        transition.PolicyEnforced,
			"hourlyLimitMultiplier": transition.HourlyLimitMultiplier,
			"skipWarming":           transition.SkipWarming,
			"effect":                effect,
			"remediation":           remediation,
		})
	return err
}

// SubmissionGate emits at most one event per member/domain/reason/hour. SMTP
// clients commonly retry the same rejected message many times; the hourly
// idempotency bucket preserves a useful signal without notification storms.
func (n *MemberHealthNotifier) SubmissionGate(ctx context.Context, gate SubmissionGate) {
	if n == nil || n.emitter == nil || gate.MemberDID == "" || gate.ReasonCode == "" {
		return
	}
	eventType := relaystore.WebhookEventSubmissionRejected
	if gate.Temporary {
		eventType = relaystore.WebhookEventSubmissionThrottled
	}
	window := n.now().UTC().Truncate(time.Hour)
	n.emitter.Emit(ctx, gate.MemberDID, gate.Domain, eventType,
		fmt.Sprintf("submission:%s:%s:%s", gate.Domain, gate.ReasonCode, window.Format(time.RFC3339)),
		map[string]any{
			"reasonCode":      gate.ReasonCode,
			"temporary":       gate.Temporary,
			"summary":         gate.Summary,
			"remediation":     gate.Remediation,
			"windowStartedAt": window.Format(time.RFC3339),
		})
}

func policyNotificationDetails(transition relay.PolicyTransition) (reasonCode, effect, remediation string) {
	switch transition.Label {
	case "auto_suspended":
		if !transition.PolicyEnforced {
			return ReasonOspreyAutoSuspended, "policy_observed_unenforced", "This Osprey policy was observed but is not enforced by this relay configuration."
		}
		if !transition.Active {
			if !transition.PolicyStateKnown {
				return ReasonOspreyAutoSuspended, "effective_policy_unknown", "Check your Comail status before resuming sends."
			}
			if transition.SendingBlocked {
				return ReasonOspreyAutoSuspended, "sending_still_blocked", "Another account or safety gate still blocks sending; check your Comail status."
			}
			return ReasonOspreyAutoSuspended, "sending_restored", "No action is required."
		}
		return ReasonOspreyAutoSuspended, "sending_blocked", "Review your Comail status and contact support if the traffic was expected."
	case "domain_spray_suspended", "content_spray_extreme":
		reasonCode = ReasonOspreyDomainSpray
		blockedRemediation := "Review the recipient-domain burst and contact support if it was expected."
		if transition.Label == "content_spray_extreme" {
			reasonCode = ReasonOspreyContentSpray
			blockedRemediation = "Review the repeated message traffic and contact support if it was expected."
		}
		if !transition.PolicyEnforced {
			return reasonCode, "policy_observed_unenforced", "This Osprey policy was observed but is not enforced by this relay configuration."
		}
		if !transition.Active {
			if !transition.PolicyStateKnown {
				return reasonCode, "effective_policy_unknown", "Check your Comail status before resuming sends."
			}
			if transition.SendingBlocked {
				return reasonCode, "sending_still_blocked", "Another account or safety gate still blocks sending; check your Comail status."
			}
			if transition.AccountClass == relaystore.AccountClassEnterprise {
				return reasonCode, "enterprise_exception_cleared", "No action is required."
			}
			return reasonCode, "sending_restored", "No action is required."
		}
		if !transition.SendingBlocked {
			if !transition.PolicyStateKnown {
				return reasonCode, "effective_policy_unknown", "Check your Comail status to confirm whether sending is available."
			}
			return reasonCode, "enterprise_exception_applied", "Sending remains available under the account's enterprise exception."
		}
		return reasonCode, "sending_blocked", blockedRemediation
	case "burst_warming":
		if !transition.PolicyEnforced {
			return ReasonOspreyBurstWarming, "policy_observed_unenforced", "This Osprey policy was observed but is not enforced by this relay configuration."
		}
		if !transition.Active {
			if !transition.PolicyStateKnown {
				return ReasonOspreyBurstWarming, "effective_policy_unknown", "Check your Comail status before increasing the send rate."
			}
			if transition.HourlyLimitMultiplier > 0 && transition.HourlyLimitMultiplier < 1 {
				return ReasonOspreyBurstWarming, "hourly_limit_still_reduced", "A current warming policy still reduces the hourly limit; check your Comail status."
			}
			if transition.SendingBlocked {
				return ReasonOspreyBurstWarming, "sending_still_blocked", "Another account or safety gate still blocks sending; check your Comail status."
			}
			return ReasonOspreyBurstWarming, "hourly_limit_restored", "No action is required."
		}
		return ReasonOspreyBurstWarming, "hourly_limit_reduced", "Reduce the send rate until the temporary warming policy clears."
	case "highly_trusted":
		if !transition.PolicyEnforced {
			return ReasonOspreyHighlyTrusted, "policy_observed_unenforced", "This Osprey policy was observed but is not enforced by this relay configuration."
		}
		if !transition.Active {
			if !transition.PolicyStateKnown {
				return ReasonOspreyHighlyTrusted, "effective_policy_unknown", "Check your Comail status to confirm the current warming policy."
			}
			if transition.SkipWarming {
				return ReasonOspreyHighlyTrusted, "warming_bypass_still_active", "The current trusted-sender policy still bypasses warming."
			}
			return ReasonOspreyHighlyTrusted, "warming_bypass_cleared", "Normal warming policy applies."
		}
		return ReasonOspreyHighlyTrusted, "warming_bypassed", "No action is required."
	default:
		return "", "", ""
	}
}
