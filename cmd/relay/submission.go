// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"

	"github.com/emersion/go-smtp"
)

// submissionHandler authenticates members, checks submission policy, and queues mail.
type submissionHandler struct {
	store        *relaystore.Store
	accounts     relay.AccountReader
	queue        *relay.Queue
	metrics      *relay.Metrics
	rateLimiter  *relay.RateLimiter
	creditPolicy *relaystore.CreditPolicy
	labelChecker *relay.LabelChecker
	// Verify current control of the exact sender domain at final acceptance.
	// Do not cache positive results; each acceptance must verify again.
	domainControlVerifier senderDomainControlVerifier
	ospreyEnforcer        *relay.OspreyEnforcer
	ospreyEmitter         *osprey.Emitter
	memberHealth          *webhooks.MemberHealthNotifier
	unsubscriber          *relay.Unsubscriber
	operatorKeys          *relay.DKIMKeys
	// Use the same HMAC key as inbound bounce verification. A nil signer uses
	// the unsigned legacy format, accepted only by a matching nil inbound signer.
	verpSigner   *relay.VERPSigner
	dkimDNSCache *relay.DKIMDNSCache
	smtpDNSGate  *relay.DNSGate
	// Check sending-domain pauses before SMTP, HTTP, and XRPC acceptance.
	// A nil callback disables this early check; final stored policy is checked separately.
	domainPauseCheck func(ctx context.Context, domain string) (paused bool, reason string, err error)
	cfg              *RelayConfig
	warmingCfg       relay.WarmingConfig
	// Record submission and recipient-attempt statistics. Nil hooks are safe.
	sentinel *sentinel.Engine
	// Verify atproto service-auth JWTs for XRPC sends. An unwired verifier
	// returns 501 instead of accepting unverifiable tokens.
	serviceAuth    *serviceauth.Verifier
	pdsInboxIssuer string
	pdsHost        pdsAttemptHost
	// Inbox alias-sender authority. Nil refuses every non-mailbox Inbox sender.
	inboxAliasSenders         *appcontrol.Client
	inboxDomainSigning        *appcontrol.Client
	inboxDomainProvisionToken string
	// Inbox local delivery authority. Nil sends every new recipient over SMTP.
	inboxLocalDeliveries *appcontrol.Client
	// HTTP credential failures have a separate budget from SMTP. Throttle by
	// RemoteAddr before expensive verification; client-supplied forwarding headers
	// do not identify the source. A nil throttle allows requests.
	authThrottle *relay.AuthFailureThrottle
}

type senderDomainControlVerifier interface {
	Verify(ctx context.Context, did, domain string) (ok bool, method string, err error)
}

func (h *submissionHandler) memberStatusEndpoint() string {
	if h == nil || h.cfg == nil {
		return relay.MemberStatusEndpoint("")
	}
	return relay.MemberStatusEndpoint(h.cfg.PublicBaseURL)
}

type submissionGateClass uint8

const (
	submissionGatePolicyUnavailable submissionGateClass = iota + 1
	submissionGateAccountInactive
	submissionGateDomainPaused
	submissionGateDomainControlInvalid
	submissionGateDomainControlUnavailable
	submissionGateAllRecipientsSuppressed
)

// submissionGateError retains the SMTP response and exposes a typed reason to
// HTTP and XRPC adapters. Do not classify errors by parsing mutable messages.
type submissionGateError struct {
	class   submissionGateClass
	smtpErr *smtp.SMTPError
}

func (e *submissionGateError) Error() string { return e.smtpErr.Error() }
func (e *submissionGateError) Unwrap() error { return e.smtpErr }

func newSubmissionGateError(class submissionGateClass, code int, enhanced smtp.EnhancedCode, message string) error {
	return &submissionGateError{
		class: class,
		smtpErr: &smtp.SMTPError{
			Code: code, EnhancedCode: enhanced, Message: message,
		},
	}
}

// senderDomainControlErr checks current sender-domain control for all send paths.
// Missing proof is a permanent denial; an unavailable verifier is retryable.
func (h *submissionHandler) senderDomainControlErr(ctx context.Context, did, senderDomain string) error {
	if h == nil || h.domainControlVerifier == nil {
		return newSubmissionGateError(
			submissionGateDomainControlUnavailable,
			451,
			smtp.EnhancedCode{4, 7, 0},
			"Sender-domain control cannot be verified right now, please retry",
		)
	}

	verifyCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ok, method, err := h.domainControlVerifier.Verify(verifyCtx, did, senderDomain)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return newSubmissionGateError(
				submissionGateDomainControlUnavailable, 451, smtp.EnhancedCode{4, 7, 0},
				"Sender-domain control cannot be verified right now, please retry",
			)
		}
		log.Printf("submission.domain_control: did=%s domain=%s result=unavailable error=%v",
			loghash.ForLog(did), senderDomain, err)
		if h.metrics != nil {
			h.metrics.MessagesRejected.WithLabelValues("domain_control_unavailable").Inc()
		}
		h.notifySubmissionGate(ctx, did, senderDomain, webhooks.ReasonDomainControlUnavailable, true)
		return newSubmissionGateError(
			submissionGateDomainControlUnavailable, 451, smtp.EnhancedCode{4, 7, 0},
			"Sender-domain control cannot be verified right now, please retry",
		)
	}
	if !ok {
		log.Printf("submission.domain_control: did=%s domain=%s result=invalid", loghash.ForLog(did), senderDomain)
		if h.metrics != nil {
			h.metrics.MessagesRejected.WithLabelValues("domain_control_invalid").Inc()
		}
		h.notifySubmissionGate(ctx, did, senderDomain, webhooks.ReasonDomainControlInvalid, false)
		return newSubmissionGateError(
			submissionGateDomainControlInvalid, 550, smtp.EnhancedCode{5, 7, 1},
			"Sending is blocked until this domain proves current control for your account",
		)
	}
	log.Printf("submission.domain_control: did=%s domain=%s result=verified method=%s",
		loghash.ForLog(did), senderDomain, method)
	return nil
}

// domWarmClock prefers the operator-adjustable domain warm start, then domain
// creation, then account creation. Both advisory and final checks use this order.
func domWarmClock(member *relay.AuthMember) time.Time {
	clock := member.DomainWarmStartAt
	if clock.IsZero() {
		clock = member.DomainCreatedAt
	}
	if clock.IsZero() {
		clock = member.CreatedAt
	}
	return clock
}

// buildSendAuthMember gives HTTP and XRPC the same domain credentials, warming
// clocks, and account/domain overrides used by SMTP.
func buildSendAuthMember(mwd *relay.MemberWithDomains, matched *relay.DomainInfo) *relay.AuthMember {
	return &relay.AuthMember{
		DID:                       mwd.DID,
		Domain:                    matched.Domain,
		Status:                    mwd.Status,
		SendCount:                 mwd.SendCount,
		DKIMKeys:                  matched.DKIMKeys,
		DKIMSelector:              matched.DKIMSelector,
		HourlyLimit:               mwd.HourlyLimit,
		DailyLimit:                mwd.DailyLimit,
		Plan:                      mwd.Plan,
		AccountClass:              mwd.AccountClass,
		FoundingMember:            mwd.FoundingMember,
		WarmingOverride:           mwd.WarmingOverride,
		DomainWarmingOverride:     matched.WarmingOverride,
		DomainHourlyLimitOverride: matched.HourlyLimitOverride,
		DomainDailyLimitOverride:  matched.DailyLimitOverride,
		CreatedAt:                 mwd.CreatedAt,
		DomainCreatedAt:           matched.CreatedAt,
		DomainWarmStartAt:         matched.WarmStartAt,
	}
}

// LookupAccountClass refreshes mutable safety state at MAIL FROM. Reuse
// credentials verified at AUTH instead of loading DKIM and API keys again;
// repeated MAIL/RSET commands do not consume message quota.
func (h *submissionHandler) LookupAccountClass(ctx context.Context, did string) (string, error) {
	member, err := h.accounts.GetMember(ctx, did)
	if err != nil {
		return "", err
	}
	if member == nil {
		return "", &smtp.SMTPError{
			Code:         535,
			EnhancedCode: smtp.EnhancedCode{5, 7, 8},
			Message:      "account not found",
		}
	}

	pending, err := h.accounts.IsDeletionPending(ctx, member.DID)
	if err != nil {
		log.Printf("submission.deletion_gate: did=%s IsDeletionPending error: %v", loghash.ForLog(member.DID), err)
		return "", err
	}
	if pending {
		return "", &smtp.SMTPError{
			Code:         535,
			EnhancedCode: smtp.EnhancedCode{5, 7, 8},
			Message:      "account pending deletion",
		}
	}
	if member.Status != relaystore.StatusActive {
		return "", &smtp.SMTPError{
			Code:         535,
			EnhancedCode: smtp.EnhancedCode{5, 7, 8},
			Message:      "account is not active",
		}
	}

	if h.ospreyEnforcer != nil {
		policy, perr := h.ospreyEnforcer.GetPolicy(ctx, member.DID)
		if h.metrics != nil {
			if h.ospreyEnforcer.Reachable() {
				h.metrics.OspreyReachable.Set(1)
			} else {
				h.metrics.OspreyReachable.Set(0)
			}
		}
		if errors.Is(perr, relay.ErrOspreyColdCache) {
			h.notifySubmissionGate(ctx, member.DID, "", webhooks.ReasonOspreyUnavailable, true)
			if h.metrics != nil {
				h.metrics.MessagesRejected.WithLabelValues("osprey_cold_cache").Inc()
			}
			return "", &smtp.SMTPError{
				Code:         451,
				EnhancedCode: smtp.EnhancedCode{4, 7, 0},
				Message:      "Safety check temporarily unavailable, please retry in a few minutes",
			}
		}
		if relay.PolicyBlocksAccount(policy, member.AccountClass) {
			h.notifySubmissionGate(ctx, member.DID, "", policyBlockReason(policy), false)
			if h.metrics != nil {
				h.metrics.MessagesRejected.WithLabelValues("osprey_label_suspended").Inc()
			}
			return "", &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "Account flagged by safety system, check status: GET " + h.memberStatusEndpoint() + "?did=" + member.DID + " with Authorization: Bearer header",
			}
		}
	}

	accountClass := member.AccountClass
	if accountClass == "" {
		accountClass = relaystore.AccountClassStandard
	}
	return accountClass, nil
}

// Lookup loads SMTP credentials and reconstructed DKIM keys by DID or domain.
// Mutable Osprey policy is checked after credential verification and again at
// MAIL FROM so unauthenticated lookups cannot emit member alerts.
func (h *submissionHandler) Lookup(ctx context.Context, did string) (*relay.MemberWithDomains, error) {
	member, domains, err := h.accounts.GetMemberWithDomains(ctx, did)
	if err != nil {
		return nil, err
	}

	// Allow domain usernames for SMTP clients that cannot preserve DID colons
	// in URL userinfo.
	if member == nil && !strings.HasPrefix(did, "did:") {
		m, d, err := h.accounts.GetMemberByDomain(ctx, did)
		if err != nil {
			return nil, err
		}
		if m != nil {
			member = m
			domains = []relaystore.MemberDomain{*d}
		}
	}

	if member == nil {
		return nil, nil
	}

	// Pending deletion blocks authentication immediately.
	pending, perr := h.accounts.IsDeletionPending(ctx, member.DID)
	if perr != nil {
		log.Printf("submission.deletion_gate: did=%s IsDeletionPending error: %v", member.DID, perr)
		return nil, perr
	}
	if pending {
		log.Printf("submission.deletion_gate: did=%s action=block_auth reason=pending_deletion", member.DID)
		if h.metrics != nil {
			h.metrics.MessagesRejected.WithLabelValues("pending_deletion").Inc()
		}
		return nil, &smtp.SMTPError{
			Code:         535,
			EnhancedCode: smtp.EnhancedCode{5, 7, 8},
			Message:      "account pending deletion",
		}
	}

	domainInfos := make([]relay.DomainInfo, len(domains))
	for i, d := range domains {
		keys, err := relay.DKIMKeysFromStored(d.DKIMSelector, d.DKIMRSAPriv, d.DKIMEdPriv)
		if err != nil {
			return nil, fmt.Errorf("deserialize DKIM keys for %s/%s: %w", did, d.Domain, err)
		}
		domainInfos[i] = relay.DomainInfo{
			Domain:              d.Domain,
			OwnershipID:         d.OwnershipID,
			APIKeyHash:          d.APIKeyHash,
			DKIMKeys:            keys,
			DKIMSelector:        d.DKIMSelector,
			CreatedAt:           d.CreatedAt,
			WarmStartAt:         d.WarmStartAt,
			WarmingOverride:     d.WarmingOverride,
			HourlyLimitOverride: d.HourlyLimitOverride,
			DailyLimitOverride:  d.DailyLimitOverride,
		}
	}

	// Authentication checks active named keys before legacy per-domain hashes.
	// A failed key lookup must not silently disable account-scoped credentials.
	activeKeys, err := h.accounts.ListActiveAPIKeys(ctx, member.DID)
	if err != nil {
		return nil, fmt.Errorf("list active api keys for %s: %w", member.DID, err)
	}
	apiKeys := make([]relay.APIKeyAuth, len(activeKeys))
	for i, k := range activeKeys {
		apiKeys[i] = relay.APIKeyAuth{
			ID:          k.ID,
			Hash:        k.KeyHash,
			ScopeDomain: k.ScopeDomain,
		}
	}

	mwd := &relay.MemberWithDomains{
		DID:             member.DID,
		Status:          member.Status,
		SendCount:       member.SendCount,
		HourlyLimit:     member.HourlyLimit,
		DailyLimit:      member.DailyLimit,
		Plan:            member.Plan,
		AccountClass:    member.AccountClass,
		FoundingMember:  member.FoundingMember,
		WarmingOverride: member.WarmingOverride,
		CreatedAt:       member.CreatedAt,
		Domains:         domainInfos,
		APIKeys:         apiKeys,
	}

	return mwd, nil
}

// effectiveAccountLimits applies the shared entitlement rules, including the
// founder floor. Stored limits above that floor are preserved.
func (h *submissionHandler) effectiveAccountLimits(m *relay.AuthMember) (hourly, daily int) {
	ent := admin.ResolveEntitlements(m.FoundingMember, m.Plan, m.HourlyLimit, m.DailyLimit)
	return ent.AccountHourly, ent.AccountDaily
}

// sendingLimits is shared by the quota debit and the private allowance read.
func (h *submissionHandler) sendingLimits(member *relay.AuthMember, accounting *pdsAccounting, policy *relay.LabelPolicy, now time.Time) (hourly, daily int, accountTier string, domHourly, domDaily int, domainTier string) {
	acctHourly, acctDaily := h.effectiveAccountLimits(member)
	if accounting != nil && accounting.hosted {
		acctHourly, acctDaily = h.rateLimiter.CapacityLimits()
	}
	accountWarming := h.warmingCfg
	accountOverride := member.WarmingOverride
	if accounting != nil && accounting.sharedSigner {
		accountWarming = relay.DefaultInboxWarmingConfig()
	}
	if accounting != nil && accounting.hosted && accounting.paidInboxPlan {
		accountOverride = relay.TierWarmed
	}
	hourly, daily, accountTier = relay.WarmingLimitsAndTierForPolicy(accountWarming, accountOverride, member.CreatedAt, now, acctHourly, acctDaily, policy)

	domClock := domWarmClock(member)
	domOverride := relay.EffectiveDomainOverride(member.DomainWarmingOverride, member.WarmingOverride)
	domainCeilingHourly, domainCeilingDaily := relay.EffectiveDomainLimits(acctHourly, acctDaily, member.DomainHourlyLimitOverride, member.DomainDailyLimitOverride)
	domHourly, domDaily, domainTier = relay.WarmingLimitsAndTierForPolicy(h.warmingCfg, domOverride, domClock, now, domainCeilingHourly, domainCeilingDaily, policy)
	return
}

// domainPausedErr rejects a known pause with 550. The early callback check
// allows sends when unwired or when its lookup fails; final acceptance also
// checks the stored domain policy.
func (h *submissionHandler) domainPausedErr(ctx context.Context, did, domain string) error {
	if err := h.checkInboxSendingPause(ctx, "", domain); err != nil {
		return newSubmissionGateError(submissionGatePolicyUnavailable, 451, smtp.EnhancedCode{4, 7, 1}, "Sending is temporarily paused. Try again later.")
	}
	if h.domainPauseCheck == nil {
		return nil
	}
	paused, reason, err := h.domainPauseCheck(ctx, domain)
	if err != nil {
		log.Printf("domain_pause.check_error: domain=%s err=%v allow=true", domain, err)
		return nil
	}
	if !paused {
		return nil
	}
	return h.domainPausedRejection(ctx, did, domain, reason)
}

// domainPausedRejection shares rejection, notification, and metrics with the
// final stored-policy check, without reading pause state a second time.
func (h *submissionHandler) domainPausedRejection(ctx context.Context, did, domain, reason string) error {
	if reason == "" {
		reason = "a reputation safety policy is active"
	}
	log.Printf("domain_pause.send_blocked: domain=%s reason=%q", domain, reason)
	if h.metrics != nil {
		h.metrics.MessagesRejected.WithLabelValues("domain_paused").Inc()
	}
	h.notifySubmissionGate(ctx, did, domain, webhooks.ReasonDomainPaused, false)
	return newSubmissionGateError(
		submissionGateDomainPaused,
		550,
		smtp.EnhancedCode{5, 7, 1},
		"Sending domain is paused due to reputation ("+reason+"). Sending is disabled until the domain is restored — contact support.",
	)
}

// Check applies advisory rate, warming, label, and safety gates at RCPT TO.
// Final acceptance refreshes policy and records the batch rate budget.
func (h *submissionHandler) Check(ctx context.Context, member *relay.AuthMember, from, to string) error {
	return h.check(ctx, member, from, to, false)
}

func (h *submissionHandler) check(ctx context.Context, member *relay.AuthMember, from, to string, skipRate bool) error {
	return h.checkWithLabelOwner(ctx, member, from, to, skipRate, member.DID)
}

func (h *submissionHandler) checkWithLabelOwner(ctx context.Context, member *relay.AuthMember, from, to string, skipRate bool, labelOwner string) error {
	now := time.Now().UTC()

	// Reject known pauses before quota checks.
	if err := h.domainPausedErr(ctx, member.DID, member.Domain); err != nil {
		return err
	}

	// Use one policy snapshot for this check's warming and suspension decisions.
	var policy *relay.LabelPolicy
	if h.ospreyEnforcer != nil {
		p, err := h.ospreyEnforcer.GetPolicy(ctx, member.DID)
		if errors.Is(err, relay.ErrOspreyColdCache) {
			h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonOspreyUnavailable, true)
			return fmt.Errorf("451 osprey unreachable, please retry")
		}
		policy = p
	}

	// Reject a configured DKIM DNS mismatch before consuming rate quota.
	if h.dkimDNSCache != nil && member.DKIMKeys != nil {
		dkimCtx, dkimCancel := context.WithTimeout(ctx, 5*time.Second)
		healthy, detail := h.dkimDNSCache.Check(dkimCtx, member.Domain, member.DKIMKeys)
		dkimCancel()
		if !healthy {
			log.Printf("dkim_dns.block: did=%s domain=%s detail=%s", member.DID, member.Domain, detail)
			if h.metrics != nil {
				h.metrics.MessagesRejected.WithLabelValues("dkim_dns_mismatch").Inc()
			}
			h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonDKIMDNSMismatch, false)
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 5},
				Message:      "DKIM DNS records do not match — update your DNS TXT records before sending (see domain page for correct values)",
			}
		}
	}

	acctHourly, acctDaily := h.effectiveAccountLimits(member)

	// An explicit warming-tier override takes precedence over the age curve
	// and a policy warming bypass.
	hourly, daily, accountTier := relay.WarmingLimitsAndTierForPolicy(h.warmingCfg, member.WarmingOverride, member.CreatedAt, now, acctHourly, acctDaily, policy)

	// Resolve the sending domain's warming clock independently of account age.
	domClock := domWarmClock(member)
	// A valid domain-tier override precedes the account override for this domain.
	domOverride := relay.EffectiveDomainOverride(member.DomainWarmingOverride, member.WarmingOverride)
	domainCeilingHourly, domainCeilingDaily := relay.EffectiveDomainLimits(acctHourly, acctDaily, member.DomainHourlyLimitOverride, member.DomainDailyLimitOverride)
	domHourly, domDaily, domainTier := relay.WarmingLimitsAndTierForPolicy(h.warmingCfg, domOverride, domClock, now, domainCeilingHourly, domainCeilingDaily, policy)

	// Check both domain and account limits; domain first gives a specific
	// rejection when a new domain has reached its own cap.
	var rlErr error
	if !skipRate {
		rlErr = h.rateLimiter.CheckDomainWarming(ctx, member.DID, member.Domain, domHourly, domDaily)
	}
	if !skipRate && rlErr == nil {
		rlErr = h.rateLimiter.Check(ctx, member.DID, member.Plan, hourly, daily)
	}
	if rlErr != nil {
		if rle, ok := rlErr.(*relay.RateLimitError); ok {
			rle.Tier = accountTier
			if strings.HasPrefix(rle.LimitType, "domain_") {
				rle.Tier = domainTier
			}
			h.metrics.RateLimitHits.WithLabelValues(rle.LimitType).Inc()
		}
		log.Printf("ratelimit.hit: did=%s domain=%s hourly_limit=%d daily_limit=%d dom_hourly=%d dom_daily=%d error=%v",
			member.DID, member.Domain, hourly, daily, domHourly, domDaily, rlErr)
		h.metrics.MessagesRejected.WithLabelValues("rate_limit").Inc()
		h.ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:    osprey.EventRelayRejected,
			SenderDID:    member.DID,
			SenderDomain: member.Domain,
			RejectReason: "rate_limit",
		})
		h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonRateLimit, true)
		return rlErr
	}

	// Reuse this check's policy snapshot; a stale cached policy can still be used.
	if h.ospreyEnforcer != nil {
		if h.metrics.OspreyReachable != nil {
			if h.ospreyEnforcer.Reachable() {
				h.metrics.OspreyReachable.Set(1)
			} else {
				h.metrics.OspreyReachable.Set(0)
			}
		}
		if relay.PolicyBlocksAccount(policy, member.AccountClass) {
			log.Printf("osprey.enforce: did=%s action=block_send reason=%s", member.DID, policy.SuspendReason)
			h.metrics.OspreyChecksTotal.WithLabelValues("blocked").Inc()
			h.metrics.MessagesRejected.WithLabelValues("osprey_suspended").Inc()
			h.ospreyEmitter.Emit(ctx, osprey.EventData{
				EventType:    osprey.EventRelayRejected,
				SenderDID:    member.DID,
				SenderDomain: member.Domain,
				RejectReason: "osprey_auto_suspended",
			})
			h.notifySubmissionGate(ctx, member.DID, member.Domain, policyBlockReason(policy), false)
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "Account suspended by safety system — check status: GET " + h.memberStatusEndpoint() + "?did=" + member.DID + " with Authorization: Bearer header",
			}
		}
		h.metrics.OspreyChecksTotal.WithLabelValues("allowed").Inc()
	}

	// Unavailable or missing authorization labels block sending.
	started := time.Now()
	ok, cached, err := h.labelChecker.CheckLabelsWithCache(ctx, labelOwner, member.SendCount)
	if err != nil {
		log.Printf("label.check: did=%s result=error labeler_reachable=false error=%v", member.DID, err)
		h.metrics.LabelerReachable.Set(0)
		h.metrics.MessagesRejected.WithLabelValues("label_denied").Inc()
		h.ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:    osprey.EventRelayRejected,
			SenderDID:    member.DID,
			SenderDomain: member.Domain,
			RejectReason: "label_unavailable",
		})
		h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonLabelUnavailable, true)
		return fmt.Errorf("451 temporary error — label verification unavailable")
	}
	h.metrics.LabelerReachable.Set(1)
	if !ok {
		log.Printf("label.check: did=%s result=denied", member.DID)
		h.metrics.MessagesRejected.WithLabelValues("label_denied").Inc()
		h.ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:    osprey.EventRelayRejected,
			SenderDID:    member.DID,
			SenderDomain: member.Domain,
			RejectReason: "label_denied",
		})
		h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonLabelDenied, false)
		return fmt.Errorf("550 sending not authorized — required labels missing")
	}
	log.Printf("label.check: did=%s result=ok cache_hit=%t elapsed_ms=%d", loghash.ForLog(member.DID), cached, time.Since(started).Milliseconds())
	return nil
}

func policyBlockReason(policy *relay.LabelPolicy) string {
	if policy != nil && policy.Suspended {
		return webhooks.ReasonOspreyAutoSuspended
	}
	if policy != nil && policy.ContentSpraySuspended && !policy.DomainSpraySuspended {
		return webhooks.ReasonOspreyContentSpray
	}
	return webhooks.ReasonOspreyDomainSpray
}

func (h *submissionHandler) notifySubmissionGate(ctx context.Context, did, domain, reasonCode string, temporary bool) {
	if h.memberHealth == nil {
		return
	}
	summary, remediation := submissionGateCopy(reasonCode, h.memberStatusEndpoint())
	h.memberHealth.SubmissionGate(ctx, webhooks.SubmissionGate{
		MemberDID: did, Domain: domain, ReasonCode: reasonCode, Temporary: temporary,
		Summary: summary, Remediation: remediation,
	})
}

func submissionGateCopy(reasonCode, memberStatusEndpoint string) (summary, remediation string) {
	switch reasonCode {
	case webhooks.ReasonDomainPaused:
		return "Sending is blocked because this domain is paused.", "Open the domain status page to review the pause reason and restoration steps."
	case webhooks.ReasonOspreyAutoSuspended, webhooks.ReasonOspreyDomainSpray, webhooks.ReasonOspreyContentSpray:
		return "Sending is blocked by an active safety policy.", "Open " + memberStatusEndpoint + " for the effective policy and contact support if the traffic was expected."
	case webhooks.ReasonOspreyUnavailable:
		return "Submissions are temporarily deferred because the safety check is unavailable.", "Retry in a few minutes; Comail will alert operators if the outage persists."
	case webhooks.ReasonDKIMDNSMismatch:
		return "Sending is blocked because the published DKIM records do not match Comail.", "Update the domain's DNS TXT records using the values on its Comail domain page."
	case webhooks.ReasonRateLimit:
		return "The submission exceeded the effective sending rate.", "Slow the sending rate and review the effective limits at " + memberStatusEndpoint + "."
	case webhooks.ReasonLabelUnavailable:
		return "Submissions are temporarily deferred because authorization labels cannot be verified.", "Retry in a few minutes."
	case webhooks.ReasonLabelDenied:
		return "Sending is blocked because required authorization labels are missing.", "Open the Comail domain status page and contact support if verification should be complete."
	case webhooks.ReasonDomainControlInvalid:
		return "Sending is blocked because current control of this domain is not proven.", "Publish the control TXT record shown on the Comail domain page, then verify again."
	case webhooks.ReasonDomainControlUnavailable:
		return "Submissions are temporarily deferred because domain control cannot be verified.", "Retry in a few minutes; keep the current control record published."
	default:
		return "A submission gate prevented sending.", "Open " + memberStatusEndpoint + " for details."
	}
}

// Accept maps recipient outcomes to the SMTP DATA response. Reject when all
// recipients fail; accepting partial delivery avoids retrying recipients
// already queued.
func (h *submissionHandler) Accept(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte) error {
	outcomes, err := h.acceptWithOutcomes(ctx, member, from, to, data, true)
	if errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		// A budget-feed outage after grace expiry is temporary: defer
		// with 451 instead of permanently bouncing a funded sender.
		return errors.Join(err, &smtp.SMTPError{
			Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Credit budget temporarily unavailable; please retry",
		})
	}
	if errors.Is(err, relaystore.ErrInsufficientCredits) {
		return errors.Join(err, &smtp.SMTPError{
			Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: err.Error(),
		})
	}
	if err != nil {
		return err
	}
	succeeded, failed, retryAll, lastErr := relay.AggregateRecipientOutcomes(outcomes)
	if h.metrics.PartialDeliveryRecipients != nil {
		if succeeded > 0 {
			h.metrics.PartialDeliveryRecipients.WithLabelValues("succeeded").Add(float64(succeeded))
		}
		if failed > 0 {
			h.metrics.PartialDeliveryRecipients.WithLabelValues("failed").Add(float64(failed))
		}
	}
	if retryAll {
		h.metrics.MessagesRejected.WithLabelValues("delivery_failed").Inc()
		log.Printf("smtp.delivery_all_failed: did=%s recipients=%d last_error=%v", member.DID, len(to), lastErr)
		return fmt.Errorf("451 delivery queue error — try again later: %w", lastErr)
	}
	if failed > 0 {
		if h.metrics.PartialDeliveries != nil {
			h.metrics.PartialDeliveries.Inc()
		}
		log.Printf("smtp.partial_delivery: did=%s succeeded=%d failed=%d last_error=%v", member.DID, succeeded, failed, lastErr)
	}
	return nil
}

// AcceptWithOutcomes checks the batch, filters suppression, records rate
// budgets, signs each recipient's message, and persists and queues it.
// HTTP callers can report individual recipient outcomes.
func (h *submissionHandler) AcceptWithOutcomes(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte) ([]relay.RecipientOutcome, error) {
	return h.acceptWithOutcomes(ctx, member, from, to, data, false)
}

func (h *submissionHandler) CheckRecipient(ctx context.Context, member *relay.AuthMember, recipient string) error {
	until, err := h.store.RecipientSoftBounceCooldown(ctx, member.DID, recipient, time.Now().UTC())
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Recipient delivery history unavailable; please retry"}
	}
	if until.IsZero() {
		return nil
	}
	return &smtp.SMTPError{
		Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 0},
		Message: "Recipient temporarily deferred after repeated delivery failures; retry after " + until.Format(time.RFC3339),
	}
}

func (h *submissionHandler) acceptWithOutcomes(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte, smtpBatch bool) ([]relay.RecipientOutcome, error) {
	return h.acceptWithDelivery(ctx, member, from, to, data, smtpBatch, nil, nil)
}

type pdsAccounting struct {
	inboxDomainClaim string
	inboxSender      string

	sharedSigner     bool
	hosted           bool
	paidInboxPlan    bool
	actor, operation string
	entries          map[string]relaystore.PDSAccountingEntry
}

func (h *submissionHandler) acceptPDSWithAccounting(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte, deliver func(context.Context, *relay.QueueEntry) relay.DeliveryResult, accounting *pdsAccounting) ([]relay.DeliveryResult, error) {
	data, err := pdsSMTPMessage(data)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if err := relay.ValidateMailboxSender(data, member.Domain, from); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidPDSSender, err)
	}
	seen := make(map[string]bool, len(to))
	for _, recipient := range to {
		if seen[recipient] {
			return nil, errors.New("duplicate recipient")
		}
		seen[recipient] = true
	}
	byRecipient := make(map[string]relay.DeliveryResult, len(to))
	var byRecipientMu sync.Mutex // recipients are delivered concurrently
	ctx = context.WithValue(ctx, pdsReleaseKey{}, &sync.Map{})
	accepted, err := h.acceptWithDelivery(ctx, member, from, to, data, false, func(ctx context.Context, entry *relay.QueueEntry) (bool, error) {
		result := deliver(ctx, entry)
		result.Recipient = entry.To.Email
		byRecipientMu.Lock()
		byRecipient[entry.To.Email] = result
		byRecipientMu.Unlock()
		return result.Status == "sent", nil
	}, accounting)
	if err != nil {
		return nil, err
	}
	for _, outcome := range accepted {
		if outcome.Err == nil {
			continue
		}
		result := relay.DeliveryResult{Recipient: outcome.Recipient, Status: "deferred"}
		if errors.Is(outcome.Err, relaystore.ErrPDSAccountingUnavailable) {
			result.Status = "failed"
		}
		var response *smtp.SMTPError
		if errors.As(outcome.Err, &response) {
			if response.Code >= 400 && response.Code < 500 {
				result.SMTPCode = response.Code
			}
			if response.Code >= 500 && response.Code < 600 {
				result.Status = "failed"
			}
		}
		byRecipient[outcome.Recipient] = result
	}
	results := make([]relay.DeliveryResult, 0, len(to))
	for _, recipient := range to {
		result, ok := byRecipient[recipient]
		if !ok {
			result = relay.DeliveryResult{Recipient: recipient, Status: "failed"}
		}
		results = append(results, result)
	}
	return results, err
}

func (h *submissionHandler) deliveryAccountClass(ctx context.Context, member *relay.AuthMember, accounting *pdsAccounting) (string, error) {
	if accounting != nil && accounting.inboxDomainClaim != "" {
		return relaystore.AccountClassStandard, h.checkInboxDomainSender(ctx, member.DID, accounting.inboxSender, accounting.inboxDomainClaim, member.DKIMKeys.Selector)
	}
	if accounting != nil && accounting.sharedSigner {
		return relaystore.AccountClassStandard, h.authorizeInboxSender(ctx, member.DID)
	}
	policyContext, err := h.accounts.GetMemberPolicyContext(ctx, member.DID, member.Domain)
	if err != nil {
		// Preserve cancellation for disconnected HTTP clients and SMTP sessions.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("load final account policy: %w", err)
		}
		if errors.Is(err, sql.ErrNoRows) {
			if h.metrics != nil {
				h.metrics.MessagesRejected.WithLabelValues("account_inactive").Inc()
			}
			return "", newSubmissionGateError(
				submissionGateAccountInactive, 550, smtp.EnhancedCode{5, 7, 1}, "Account is not active",
			)
		}
		log.Printf("submission.final_policy_context_error: did=%s error=%v defer=true", loghash.ForLog(member.DID), err)
		return "", newSubmissionGateError(
			submissionGatePolicyUnavailable,
			451,
			smtp.EnhancedCode{4, 7, 0},
			"Account policy state temporarily unavailable, please retry",
		)
	}
	if policyContext.Status != relaystore.StatusActive || policyContext.DeletionPending {
		if h.metrics != nil {
			h.metrics.MessagesRejected.WithLabelValues("account_inactive").Inc()
		}
		return "", newSubmissionGateError(
			submissionGateAccountInactive, 550, smtp.EnhancedCode{5, 7, 1}, "Account is not active",
		)
	}
	if member.Domain != "" && !policyContext.DomainOwned {
		if h.metrics != nil {
			h.metrics.MessagesRejected.WithLabelValues("account_inactive").Inc()
		}
		return "", newSubmissionGateError(
			submissionGateAccountInactive, 550, smtp.EnhancedCode{5, 7, 1}, "Sending domain is not authorized for this account",
		)
	}
	// Enrollment alone does not prove current domain control. Verify live
	// handle/DNS proof before rate debit, persistence, or queueing on every
	// send surface.
	if err := h.senderDomainControlErr(ctx, member.DID, member.Domain); err != nil {
		return "", err
	}
	if policyContext.DomainPaused {
		return "", h.domainPausedRejection(ctx, member.DID, member.Domain, "")
	}
	return policyContext.AccountClass, nil
}

// pdsDeliveryConcurrency bounds direct deliveries for one PDS send. The
// spool queue runs five workers; four keeps one send from crowding it out.
const pdsDeliveryConcurrency = 4

// deliverDirect records one recipient's result. A panic fails only that
// recipient, as it did when delivery ran on the request goroutine.
func (h *submissionHandler) deliverDirect(ctx context.Context, deliver func(context.Context, *relay.QueueEntry) (bool, error), entry *relay.QueueEntry, did string, msgID int64, newMessage bool) (delivered bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("smtp.direct_delivery_panic: did=%s msg_id=%d panic=%v", did, msgID, recovered)
			err = errors.New("direct delivery failed")
		}
		if err != nil {
			// Mark a persisted message failed if delivery could not start.
			if updErr := h.store.UpdateMessageStatus(ctx, msgID, relaystore.MsgFailed, 0); updErr != nil {
				log.Printf("smtp.mark_failed_error: did=%s msg_id=%d error=%v", did, msgID, updErr)
			}
			return
		}
		// Count the direct delivery attempt once its callback returns a result.
		if newMessage {
			if incErr := h.store.IncrementSendCount(ctx, did); incErr != nil {
				log.Printf("smtp.send_count_increment_error: did=%s msg_id=%d error=%v", did, msgID, incErr)
			}
		}
	}()
	return deliver(ctx, entry)
}

func (h *submissionHandler) acceptWithDelivery(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte, smtpBatch bool, deliver func(context.Context, *relay.QueueEntry) (bool, error), accounting *pdsAccounting) ([]relay.RecipientOutcome, error) {
	// Reject invalid recipient domains before quota or queue side effects on
	// all send surfaces, including HTTP and XRPC.
	for _, recipient := range to {
		if err := relay.ValidateRecipientDomain(recipient); err != nil {
			if h.metrics != nil {
				h.metrics.MessagesRejected.WithLabelValues("recipient_domain_nonmail").Inc()
			}
			log.Printf("submission.reject: did=%s recipient=%s reason=recipient_domain_nonmail",
				loghash.ForLog(member.DID), loghash.Recipient(recipient))
			return nil, err
		}
	}

	// Reject known pauses before quota checks.
	if err := h.domainPausedErr(ctx, member.DID, member.Domain); err != nil {
		return nil, err
	}

	// Check capacity for the whole batch before rate debit. This is an early
	// check; concurrent enqueues can still change capacity.
	if deliver == nil && !h.queue.HasCapacity(len(to)) {
		h.metrics.MessagesRejected.WithLabelValues("queue_full").Inc()
		return nil, fmt.Errorf("451 delivery queue full — try again later")
	}

	// Only bulk/broadcast mail gets unsubscribe headers. Suppression applies
	// unless the category is a recognized user-initiated transaction, so omitting
	// the category cannot bypass consent checks. Strip the internal category
	// header before signing.
	category := relay.ParseCategory(data)
	data = relay.StripCategoryHeader(data)
	requiresUnsub := category.RequiresUnsubscribe()

	// If either sender-supplied RFC 8058 header exists, inject neither Comail
	// header: the sender owns the pair. Suppression still applies independently.
	senderHasUnsub := relay.HasUnsubscribeHeaders(data)

	// Parse the RFC3339 X-Comail-Send-At instruction and strip it before signing.
	// Invalid timestamps, more than two minutes in the past, or beyond 30 days
	// reject the batch with 550. A missing/empty header or tolerated past time
	// sends immediately; a future timestamp sets the earliest delivery time.
	scheduledFor, schedErr := relay.ParseSendAt(data, time.Now())
	if schedErr != nil {
		h.metrics.MessagesRejected.WithLabelValues("bad_send_at").Inc()
		log.Printf("smtp.send_at_rejected: did=%s error=%v", loghash.ForLog(member.DID), schedErr)
		return nil, &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 5, 0},
			Message:      schedErr.Error(),
		}
	}
	data = relay.StripSendAtHeader(data)
	if deliver != nil && !scheduledFor.IsZero() {
		return nil, errors.New("scheduled delivery must be managed by the mailbox")
	}

	// Check every category against the stored evidence. Only unsubscribe-only
	// rows yield to a user-initiated transaction; stronger evidence holds.
	var deliverable []string
	var suppressedCount int
	bypassedRecipients := make(map[string]bool)
	for _, r := range to {
		source, suppressed, err := h.store.GetSuppressionSource(ctx, member.DID, r)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("suppression check: %w", err)
			}
			log.Printf("suppression.check_error: did=%s recipient=%s error=%v defer=true",
				loghash.ForLog(member.DID), loghash.Recipient(r), err)
			h.metrics.MessagesRejected.WithLabelValues("suppression_check_error").Inc()
			return nil, fmt.Errorf("451 4.5.0 suppression check deferred, please retry")
		}
		if suppressed {
			if category.IsUserInitiatedTransactional() && relaystore.IsUnsubscribeSuppressionSource(source) {
				bypassedRecipients[strings.ToLower(strings.TrimSpace(r))] = true
				deliverable = append(deliverable, r)
				continue
			}
			suppressedCount++
			log.Printf("smtp.suppressed: did=%s recipient=%s source=%s", loghash.ForLog(member.DID), loghash.Recipient(r), source)
			h.metrics.MessagesRejected.WithLabelValues("suppressed").Inc()
			continue
		}
		deliverable = append(deliverable, r)
	}
	if len(deliverable) == 0 {
		log.Printf("smtp.all_suppressed: did=%s recipients=%d", loghash.ForLog(member.DID), len(to))
		return nil, newSubmissionGateError(
			submissionGateAllRecipientsSuppressed, 550, smtp.EnhancedCode{5, 7, 1},
			"All recipients have unsubscribed",
		)
	}
	if suppressedCount > 0 {
		log.Printf("smtp.partial_suppressed: did=%s total=%d suppressed=%d deliverable=%d",
			loghash.ForLog(member.DID), len(to), suppressedCount, len(deliverable))
	}

	// Refresh policy before recording the batch rate budget.
	var batchPolicy *relay.LabelPolicy
	if h.ospreyEnforcer != nil {
		p, err := h.ospreyEnforcer.GetPolicyAuthoritative(ctx, member.DID)
		if err != nil {
			// Require a current authoritative answer; a cached clear policy cannot
			// admit mail while a suspension event is in transit.
			h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonOspreyUnavailable, true)
			return nil, fmt.Errorf("451 osprey unreachable, please retry")
		}
		batchPolicy = p
	}

	// Reload status, deletion, domain ownership, pause, and account class even
	// without Osprey. Uncertain stored policy blocks acceptance before rate debit
	// or message persistence.
	accountClass, err := h.deliveryAccountClass(ctx, member, accounting)
	if err != nil {
		return nil, err
	}
	if h.ospreyEnforcer != nil {
		// Apply the authoritative policy with the freshly loaded account class
		// before any acceptance side effects.
		if relay.PolicyBlocksAccount(batchPolicy, accountClass) {
			log.Printf("osprey.enforce: did=%s action=block_accept reason=%s", loghash.ForLog(member.DID), batchPolicy.SuspendReason)
			h.metrics.OspreyChecksTotal.WithLabelValues("blocked").Inc()
			h.metrics.MessagesRejected.WithLabelValues("osprey_suspended").Inc()
			h.ospreyEmitter.Emit(ctx, osprey.EventData{
				EventType:    osprey.EventRelayRejected,
				SenderDID:    member.DID,
				SenderDomain: member.Domain,
				RejectReason: "osprey_auto_suspended",
			})
			h.notifySubmissionGate(ctx, member.DID, member.Domain, policyBlockReason(batchPolicy), false)
			return nil, &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "Account suspended by safety system — check status: GET " + h.memberStatusEndpoint() + "?did=" + member.DID + " with Authorization: Bearer header",
			}
		}
	}
	outcomes := make([]relay.RecipientOutcome, 0, len(deliverable))
	eligible := make([]string, 0, len(deliverable))
	for _, recipient := range deliverable {
		if err := h.CheckRecipient(ctx, member, recipient); err != nil {
			if smtpBatch || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				// SMTP cannot report an individual failure after DATA. If the
				// state changed since RCPT, defer before queuing any recipient.
				return nil, err
			}
			outcomes = append(outcomes, relay.RecipientOutcome{Recipient: recipient, Err: err})
			continue
		}
		eligible = append(eligible, recipient)
	}
	deliverable = eligible
	if len(deliverable) == 0 {
		return outcomes, nil
	}

	// Use the clock at the quota gate, after external policy checks.
	now := time.Now().UTC()
	hourly, daily, accountTier, domHourly, domDaily, domainTier := h.sendingLimits(member, accounting, batchPolicy, now)

	// A direct PDS attempt releases mail already accepted by Inbox. Only new
	// Relay submissions can be charged. Whenever credit enforcement is
	// configured, stage through the credit path so ReserveCreditUsage's
	// transactional snapshot check at enqueue time is the single source of
	// truth for cohort membership: a sender added to or removed from the
	// enforced cohort during this submission is billed or left uncharged
	// there. Senders outside the cohort proceed uncharged with no
	// settlement row, and no earlier lookup can let a newly enforced
	// sender bypass the reservation through the ordinary queue path.
	billSubmission := deliver == nil && h.creditPolicy != nil && h.creditPolicy.Enforce

	// needsCredit reports whether a recipient still needs a credit charge.
	// A retried PDS recipient whose earlier batch was accepted is already
	// paid for, even when the operation is retried after the balance ran out.
	needsCredit := func(recipient string) bool {
		if accounting == nil {
			return true
		}
		entry, ok := accounting.entries[recipient]
		return !ok || !entry.CreditCharged
	}

	// Reserve sending capacity at submission. A retried PDS submission charges
	// only recipients that still have uncharged records.
	var toCharge []string
	var chargeErr error
	if accounting == nil {
		chargeErr = h.rateLimiter.CheckBatchAndRecordSend(ctx, member.DID, member.Domain, len(deliverable), domHourly, domDaily, hourly, daily, now)
	} else {
		if accounting.actor != member.DID {
			return nil, relaystore.ErrPDSAccountingUnavailable
		}
		for _, recipient := range deliverable {
			entry, ok := accounting.entries[recipient]
			if !ok {
				return nil, relaystore.ErrPDSAccountingUnavailable
			}
			if entry.State == "uncharged" {
				toCharge = append(toCharge, recipient)
			} else if entry.State != "charged" {
				return nil, relaystore.ErrPDSAccountingUnavailable
			}
		}
		if len(toCharge) > 0 {
			if accounting.hosted {
				chargeErr = h.rateLimiter.RecordInboxPDSSend(ctx, member.DID, accounting.operation, toCharge, domHourly, domDaily, hourly, daily, now)
			} else {
				chargeErr = h.rateLimiter.CheckBatchAndRecordPDSSend(ctx, member.DID, member.Domain, accounting.operation, toCharge, domHourly, domDaily, hourly, daily, now)
			}
		}
	}
	if chargeErr != nil {
		var limit *relay.RateLimitError
		if errors.As(chargeErr, &limit) {
			limit.Tier = accountTier
			if strings.HasPrefix(limit.LimitType, "domain_") {
				limit.Tier = domainTier
			}
			h.metrics.RateLimitHits.WithLabelValues(limit.LimitType).Inc()
		}
		log.Printf("ratelimit.batch_reject: did=%s domain=%s recipients=%d error=%v", loghash.ForLog(member.DID), member.Domain, len(deliverable), chargeErr)
		h.metrics.MessagesRejected.WithLabelValues("rate_limit").Inc()
		h.notifySubmissionGate(ctx, member.DID, member.Domain, webhooks.ReasonRateLimit, true)
		return nil, chargeErr
	}
	for _, recipient := range toCharge {
		entry := accounting.entries[recipient]
		entry.State = "charged"
		accounting.entries[recipient] = entry
	}
	// Refund an ordinary recipient that could not be prepared for the queue.
	// PDS submissions retain the charge on their durable recipient record.
	refundPreparationFailure := func() {
		if accounting != nil {
			return
		}
		refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := h.rateLimiter.RefundSend(refundCtx, member.DID, member.Domain, now); err != nil {
			log.Printf("ratelimit.refund_error: did=%s domain=%s error=%v", loghash.ForLog(member.DID), member.Domain, err)
		}
	}

	// Reject senders with no credits (or no usable budget snapshot)
	// before any recipient work. Recipients that later fail
	// preparation refund their quota unit and never reach the
	// batch, so the billed pass below checks the budget once per
	// recipient after its insert succeeds and before any DKIM
	// signing. The reservation inside EnqueueCreditBatch stays
	// authoritative when submissions race.
	// creditMessageID names the whole billed batch. The per-recipient insert
	// records it with each queued row, and the spool stages and SQLite
	// acceptance reuse it, so startup can tell which rows belong together.
	var creditMessageID string
	if billSubmission {
		creditMessageID = "msg_" + rand.Text()
		needsAnyCredit := false
		for _, recipient := range deliverable {
			if needsCredit(recipient) {
				needsAnyCredit = true
				break
			}
		}
		// A retry whose recipients are all already charged must not be
		// rejected by an exhausted balance: nothing new would be charged.
		if needsAnyCredit {
			if err := h.store.CheckCreditBudget(ctx, member.DID, 1, now, *h.creditPolicy); err != nil {
				// No message was built, but the batch quota is already reserved:
				// return one unit per deliverable recipient.
				for range deliverable {
					refundPreparationFailure()
				}
				if errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
					h.metrics.MessagesRejected.WithLabelValues("credit_budget_unavailable").Inc()
					return nil, err
				}
				if errors.Is(err, relaystore.ErrInsufficientCredits) {
					h.metrics.MessagesRejected.WithLabelValues("insufficient_credits").Inc()
					return nil, err
				}
				log.Printf("smtp.credit_precheck_error: did=%s error=%v", loghash.ForLog(member.DID), err)
				return nil, newSubmissionGateError(submissionGatePolicyUnavailable, 451, smtp.EnhancedCode{4, 3, 0},
					"Message acceptance temporarily unavailable")
			}
		}
	}

	// Fingerprint once before adding recipient-specific headers.
	subject, body := extractSubjectAndBody(data)
	contentFP := relay.ContentFingerprint(subject, body)

	var bounceRouteID int64
	bounceEnabled, preference, bounceErr := relay.ApplicationBounceDecision(ctx, h.store, member.DID)
	if bounceErr != nil {
		log.Print("application_bounce.preference_unavailable")
	}
	if local, domain, ok := strings.Cut(from, "@"); ok && bounceEnabled &&
		(preference == nil || strings.EqualFold(domain, member.Domain) && (accounting == nil || !accounting.sharedSigner)) {
		_, routeID, owner, target, routeEndpointID, found := newAliasResolver(h.accounts)(ctx, local, domain)
		if found && owner == member.DID && target == "webhook" {
			endpoint, err := h.store.GetInboundWebhookEndpoint(ctx, routeEndpointID, owner)
			if err == nil && endpoint.DisabledAt.IsZero() {
				bounceRouteID = routeID
			}
		}
	}

	var creditBatch []*relay.QueueEntry
	// billedBatchCount counts creditBatch entries that still need a charge.
	// Entries whose earlier attempt already charged are not part of a batch.
	billedBatchCount := 0
	// newMessageIDs records rows this attempt inserted. A retried PDS
	// submission reuses rows from the earlier attempt, and those must not
	// be counted as new sends or deleted by a later credit rejection.
	newMessageIDs := make(map[int64]bool)
	// preparedRecipient is the billed pass's per-recipient state
	// between its header/insert/budget phase and its signing phase.
	// It deliberately holds no message copy: Pass 2 rebuilds the
	// headers one recipient at a time right before signing.
	type preparedRecipient struct {
		outcomeIndex int
		recipient    string
		verpFrom     string
		msgID        int64
		newMessage   bool
		// needsCredit is false when an earlier attempt already accepted and
		// charged this PDS recipient.
		needsCredit bool
		// existingStatus is the persisted row's status for a reused row.
		existingStatus string
	}
	var prepared []preparedRecipient
	outcomeStart := len(outcomes)
	outcomes = append(outcomes, make([]relay.RecipientOutcome, len(deliverable))...)
	var suppressionBypasses atomic.Int64
	recordBypass := func(recipient string) {
		if bypassedRecipients[strings.ToLower(strings.TrimSpace(recipient))] {
			suppressionBypasses.Add(1)
			log.Printf("suppression.bypassed: did=%s recipient=%s category=%s source=unsubscribe",
				loghash.ForLog(member.DID), loghash.Recipient(recipient), category.MetricLabel())
		}
	}

	// creditRejectionError cleans up a whole-message credit rejection
	// and returns the error submit should return for it: the credit
	// error itself for insufficient credits or an unavailable budget,
	// or a retryable gate error otherwise. Queued rows for every
	// recipient in creditBatch (plus newly inserted rows in prepared
	// and justInserted, the row inserted for the recipient whose
	// check just failed) are deleted on a credit rejection or marked
	// failed otherwise, staged bodies are cleared, quota units are
	// refunded only for work with no persisted row, and the rejection
	// metric is recorded once.
	creditRejectionError := func(err error, justInserted, membershipRow int64, refundUnits int) error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		creditRejected := errors.Is(err, relaystore.ErrCreditBudgetUnavailable) || errors.Is(err, relaystore.ErrInsufficientCredits)
		queueFull := errors.Is(err, relay.ErrQueueFull)
		// A full queue rejects before the batch enters the delivery queue,
		// exactly like a credit rejection: delete this attempt's rows and
		// refund the quota reserved for them.
		preQueueRejected := creditRejected || queueFull
		deleteOrFail := func(id int64) {
			if preQueueRejected {
				// The batch never entered the delivery queue, so
				// there is no send history to keep. A failed row
				// per recipient would let unfunded retries grow
				// the table without consuming the refunded quota.
				if deleteErr := h.store.DeleteRejectedMessage(cleanupCtx, id); deleteErr != nil {
					log.Printf("smtp.delete_rejected_message_error: msg_id=%d error=%v", id, deleteErr)
					if updateErr := h.store.UpdateMessageStatus(cleanupCtx, id, relaystore.MsgFailed, 0); updateErr != nil {
						log.Printf("smtp.mark_failed_error: msg_id=%d error=%v", id, updateErr)
					}
				}
				return
			}
			if updateErr := h.store.UpdateMessageStatus(cleanupCtx, id, relaystore.MsgFailed, 0); updateErr != nil {
				log.Printf("smtp.mark_failed_error: msg_id=%d error=%v", id, updateErr)
			}
		}
		cleaned := make(map[int64]bool)
		removeRow := func(id int64) {
			// creditBatch and prepared can name the same row;
			// clean each row once.
			if id == 0 || cleaned[id] {
				return
			}
			cleaned[id] = true
			deleteOrFail(id)
		}
		// A reused row keeps its message and spool copy: only this
		// attempt's unaccepted batch membership is removed. Otherwise a
		// later startup cleanup would delete the earlier attempt's live
		// queued/failed row.
		deleteMembership := func(id int64) {
			if id == 0 || newMessageIDs[id] {
				return
			}
			if delErr := h.store.DeleteCreditBatchMembership(cleanupCtx, id); delErr != nil {
				log.Printf("smtp.delete_credit_membership_error: msg_id=%d error=%v", id, delErr)
			}
		}
		deleteMembership(membershipRow)
		for _, entry := range creditBatch {
			if newMessageIDs[entry.ID] {
				removeRow(entry.ID)
			} else {
				deleteMembership(entry.ID)
			}
			clear(entry.Data)
		}
		for _, item := range prepared {
			if item.newMessage {
				removeRow(item.msgID)
			} else {
				deleteMembership(item.msgID)
			}
		}
		removeRow(justInserted)
		refund := refundUnits
		if !preQueueRejected {
			// Rows that were persisted and marked failed keep their sending
			// quota charge, matching the ordinary enqueue failure path.
			// Refunding them would let retries on an unwritable spool insert
			// unbounded failed rows for free.
			refund = max(0, refundUnits-len(cleaned))
		}
		for range refund {
			refundPreparationFailure()
		}
		if errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			h.metrics.MessagesRejected.WithLabelValues("credit_budget_unavailable").Inc()
			return err
		}
		if errors.Is(err, relaystore.ErrInsufficientCredits) {
			h.metrics.MessagesRejected.WithLabelValues("insufficient_credits").Inc()
			return err
		}
		if queueFull {
			h.metrics.MessagesRejected.WithLabelValues("queue_full").Inc()
			return fmt.Errorf("451 delivery queue full — try again later")
		}
		log.Printf("smtp.credit_acceptance_error: %v", err)
		return newSubmissionGateError(submissionGatePolicyUnavailable, 451, smtp.EnhancedCode{4, 3, 0},
			"Message acceptance temporarily unavailable")
	}
	// prepareRecipientHeaders builds one recipient's VERP return path
	// and header-stamped message copy. It reports the failing stage
	// ("header_unsub" or "header_did") so callers can log and refund
	// a preparation failure without retaining the copy.
	prepareRecipientHeaders := func(recipient string) (verpFrom string, perMsgData []byte, stage string, hdrErr error) {
		// Match the inbound verifier's HMAC key; use unsigned VERP only when
		// no signer is configured.
		if h.verpSigner != nil {
			verpFrom = h.verpSigner.ReturnPath(member.DID, recipient, h.cfg.Domain)
		} else {
			verpFrom = relay.VERPReturnPath(member.DID, recipient, h.cfg.Domain)
		}

		// Generate recipient-specific unsubscribe tokens only for bulk/broadcast
		// mail when the sender supplied neither unsubscribe header.
		perMsgData = data
		if h.unsubscriber != nil && requiresUnsub && !senderHasUnsub {
			lu, lup := h.unsubscriber.HeaderValues(member.DID, recipient, time.Now())
			withUnsub, err := prependListUnsubHeaders(data, lu, lup)
			if err != nil {
				return verpFrom, nil, "header_unsub", err
			}
			perMsgData = withUnsub
		}
		// Stamp the member DID before signing so authenticated feedback can
		// identify the sender.
		withDID, err := prependHeader(perMsgData, "X-Atmos-Member-Did", member.DID)
		if err != nil {
			return verpFrom, nil, "header_did", err
		}
		perMsgData = withDID

		// Sign Feedback-ID with both keys so receivers can trust feedback routing.
		// Collapse internal transactional categories to the public value.
		perMsgData = relay.PrependFeedbackID(perMsgData, category.FeedbackIDValue(), member.DID, member.Domain)
		return verpFrom, perMsgData, "", nil
	}

	send := func(index int, domain *relay.PDSDeliveryDomain) {
		recipient := deliverable[index]
		outcomeIndex := outcomeStart + index
		outcome := relay.RecipientOutcome{Recipient: recipient}

		verpFrom, perMsgData, stage, hdrErr := prepareRecipientHeaders(recipient)
		if hdrErr != nil {
			refundPreparationFailure()
			if stage == "header_did" {
				outcome.Err = fmt.Errorf("X-Atmos-Member-Did header: %w", hdrErr)
			} else {
				outcome.Err = fmt.Errorf("List-Unsubscribe header: %w", hdrErr)
			}
			log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=%s error=%v", member.DID, loghash.Recipient(recipient), stage, hdrErr)
			outcomes[outcomeIndex] = outcome
			return
		}

		// Insert the queued row before signing. Header preparation
		// above already ran, so a header failure never reaches the
		// database.
		var msgID int64
		if accounting != nil {
			msgID = accounting.entries[recipient].MessageID
		}
		newMessage := msgID == 0
		if !newMessage {
			existing, err := h.store.GetMessage(ctx, msgID)
			if err != nil || !h.store.MessageEnvelopeMatches(existing, member.DID, from, recipient) {
				outcome.Err = relaystore.ErrPDSAccountingUnavailable
				outcomes[outcomeIndex] = outcome
				return
			}
		}
		var insErr error
		if newMessage {
			message := &relaystore.Message{
				MemberDID:          member.DID,
				FromAddr:           from,
				ToAddr:             recipient,
				MessageID:          extractMessageID(string(data)),
				Status:             relaystore.MsgQueued,
				CreatedAt:          time.Now().UTC(),
				ContentFingerprint: contentFP,
				// Keep the sender's category claim for per-member volume analysis.
				Category: string(category),
			}
			if accounting == nil {
				msgID, insErr = h.store.InsertMessageWithBounceRoute(ctx, message, bounceRouteID)
			} else {
				msgID, insErr = h.store.InsertPDSMessageWithBounceRoute(ctx, message, bounceRouteID, accounting.operation)
			}
		}
		if insErr != nil {
			refundPreparationFailure()
			outcome.Err = &smtp.SMTPError{Code: 451, Message: "message acceptance temporarily unavailable"}
			if errors.Is(insErr, relaystore.ErrPDSAccountingUnavailable) {
				outcome.Err = relaystore.ErrPDSAccountingUnavailable
			}
			log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=insert error=%v", member.DID, loghash.Recipient(recipient), insErr)
			outcomes[outcomeIndex] = outcome
			return
		}

		// Sign each recipient's distinct headers with the member domain for
		// DMARC alignment, then the configured operator domain for feedback.
		// The strict signer rejects missing operator keys.
		signer := relay.NewDualDomainSignerStrict(member.DKIMKeys, h.operatorKeys, member.Domain, h.cfg.OperatorDKIMDomain)
		signed, signErr := signer.Sign(strings.NewReader(string(perMsgData)))
		if signErr != nil {
			if newMessage {
				// Remove the row inserted above, preserving the
				// no-row outcome of a signing failure.
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				if deleteErr := h.store.DeleteRejectedMessage(cleanupCtx, msgID); deleteErr != nil {
					log.Printf("smtp.delete_rejected_message_error: msg_id=%d error=%v", msgID, deleteErr)
					if updateErr := h.store.UpdateMessageStatus(cleanupCtx, msgID, relaystore.MsgFailed, 0); updateErr != nil {
						log.Printf("smtp.mark_failed_error: msg_id=%d error=%v", msgID, updateErr)
					}
				}
				cancel()
			}
			refundPreparationFailure()
			outcome.Err = fmt.Errorf("DKIM sign: %w", signErr)
			log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=dkim error=%v", member.DID, loghash.Recipient(recipient), signErr)
			outcomes[outcomeIndex] = outcome
			return
		}
		outcome.MsgID = msgID
		h.metrics.MessagesByCategory.WithLabelValues(category.MetricLabel()).Inc()

		entry := &relay.QueueEntry{
			ID:           msgID,
			From:         verpFrom,
			To:           relay.NewRecipientFromEmail(recipient),
			Data:         signed,
			MemberDID:    member.DID,
			SenderDomain: member.Domain,
			ScheduledFor: scheduledFor,
		}
		if deliver != nil {
			defer clear(signed)
			entry.PDSDomain = domain
			if delivered, err := h.deliverDirect(ctx, deliver, entry, member.DID, msgID, newMessage); err != nil {
				outcome.Err = fmt.Errorf("direct.deliver: %w", err)
				log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=deliver msg_id=%d error=%v", member.DID, loghash.Recipient(recipient), msgID, err)
			} else if delivered {
				recordBypass(recipient)
			}
			outcomes[outcomeIndex] = outcome
			return
		}
		enqErr := h.queue.Enqueue(entry)
		if enqErr != nil {
			// Mark a persisted message failed if enqueueing fails.
			if updErr := h.store.UpdateMessageStatus(ctx, msgID, relaystore.MsgFailed, 0); updErr != nil {
				log.Printf("smtp.mark_failed_error: did=%s msg_id=%d error=%v", member.DID, msgID, updErr)
			}
			outcome.Err = fmt.Errorf("queue.enqueue: %w", enqErr)
			log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=enqueue msg_id=%d error=%v", member.DID, loghash.Recipient(recipient), msgID, enqErr)
			outcomes[outcomeIndex] = outcome
			return
		}
		recordBypass(recipient)

		// Increment lifetime sends only after enqueue succeeds.
		if newMessage {
			if err := h.store.IncrementSendCount(ctx, member.DID); err != nil {
				log.Printf("smtp.send_count_increment_error: did=%s msg_id=%d error=%v", member.DID, msgID, err)
			}
		}

		outcomes[outcomeIndex] = outcome
	}
	if deliver == nil {
		if billSubmission {
			// Pass 1: header prep, DB insert, then an incremental
			// budget check counting only recipients inserted so
			// far. It computes no DKIM signatures and retains no
			// message copies, so an over-budget submission is
			// rejected before any signing. Header and insert
			// failures refund their quota unit here and never
			// enter prepared, so they never consume a credit.
			billedPreparedCount := 0
			for index, recipient := range deliverable {
				outcomeIndex := outcomeStart + index
				verpFrom, _, stage, hdrErr := prepareRecipientHeaders(recipient)
				if hdrErr != nil {
					refundPreparationFailure()
					outcome := relay.RecipientOutcome{Recipient: recipient}
					if stage == "header_did" {
						outcome.Err = fmt.Errorf("X-Atmos-Member-Did header: %w", hdrErr)
					} else {
						outcome.Err = fmt.Errorf("List-Unsubscribe header: %w", hdrErr)
					}
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=%s error=%v", member.DID, loghash.Recipient(recipient), stage, hdrErr)
					outcomes[outcomeIndex] = outcome
					continue
				}
				var msgID int64
				if accounting != nil {
					msgID = accounting.entries[recipient].MessageID
				}
				newMessage := msgID == 0
				var existingStatus string
				if !newMessage {
					existing, err := h.store.GetMessage(ctx, msgID)
					if err != nil || !h.store.MessageEnvelopeMatches(existing, member.DID, from, recipient) {
						outcomes[outcomeIndex] = relay.RecipientOutcome{Recipient: recipient, Err: relaystore.ErrPDSAccountingUnavailable}
						continue
					}
					existingStatus = existing.Status
				}
				var insErr error
				if newMessage {
					message := &relaystore.Message{
						MemberDID:          member.DID,
						FromAddr:           from,
						ToAddr:             recipient,
						MessageID:          extractMessageID(string(data)),
						Status:             relaystore.MsgQueued,
						CreatedAt:          time.Now().UTC(),
						ContentFingerprint: contentFP,
						Category:           string(category),
					}
					if accounting == nil {
						msgID, insErr = h.store.InsertCreditBatchMessageWithBounceRoute(ctx, message, bounceRouteID, creditMessageID)
					} else {
						msgID, insErr = h.store.InsertCreditBatchPDSMessageWithBounceRoute(ctx, message, bounceRouteID, accounting.operation, creditMessageID)
					}
				}
				if insErr != nil {
					refundPreparationFailure()
					outcome := relay.RecipientOutcome{Recipient: recipient, Err: &smtp.SMTPError{Code: 451, Message: "message acceptance temporarily unavailable"}}
					if errors.Is(insErr, relaystore.ErrPDSAccountingUnavailable) {
						outcome.Err = relaystore.ErrPDSAccountingUnavailable
					}
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=insert error=%v", member.DID, loghash.Recipient(recipient), insErr)
					outcomes[outcomeIndex] = outcome
					continue
				}
				if newMessage {
					newMessageIDs[msgID] = true
				} else if accounting != nil && !accounting.entries[recipient].CreditCharged {
					// The earlier attempt persisted this row but never
					// committed its credit reservation. Track it in this
					// batch so acceptance marks it credit_charged.
					if recErr := h.store.RecordCreditBatchMessage(ctx, msgID, creditMessageID); recErr != nil {
						refundPreparationFailure()
						log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=credit_membership msg_id=%d error=%v",
							member.DID, loghash.Recipient(recipient), msgID, recErr)
						outcomes[outcomeIndex] = relay.RecipientOutcome{Recipient: recipient, Err: &smtp.SMTPError{Code: 451, Message: "message acceptance temporarily unavailable"}}
						continue
					}
				}
				needs := needsCredit(recipient)
				if needs {
					billedPreparedCount++
					if cerr := h.store.CheckCreditBudget(ctx, member.DID, int64(billedPreparedCount), time.Now().UTC(), *h.creditPolicy); cerr != nil {
						var justInserted int64
						if newMessage {
							justInserted = msgID
						}
						// Recipients before index that failed
						// already refunded their unit; prepared
						// rows, this recipient, and every later
						// recipient have not been refunded yet.
						return nil, creditRejectionError(cerr, justInserted, msgID, len(prepared)+(len(deliverable)-index))
					}
				}
				prepared = append(prepared, preparedRecipient{
					outcomeIndex:   outcomeIndex,
					recipient:      recipient,
					verpFrom:       verpFrom,
					msgID:          msgID,
					newMessage:     newMessage,
					needsCredit:    needs,
					existingStatus: existingStatus,
				})
			}
			// Pass 2: DKIM signing. Runs only after every
			// insertable recipient passed its budget check, so
			// an over-budget submission never signs a copy.
			// EnqueueCreditBatch's reservation remains the
			// authoritative gate when submissions race: it can
			// still reject a batch that reached signing here.
			deleteNewRow := func(msgID int64, newMessage bool) {
				if !newMessage {
					return
				}
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				if deleteErr := h.store.DeleteRejectedMessage(cleanupCtx, msgID); deleteErr != nil {
					log.Printf("smtp.delete_rejected_message_error: msg_id=%d error=%v", msgID, deleteErr)
					if updateErr := h.store.UpdateMessageStatus(cleanupCtx, msgID, relaystore.MsgFailed, 0); updateErr != nil {
						log.Printf("smtp.mark_failed_error: msg_id=%d error=%v", msgID, updateErr)
					}
				}
			}
			for _, item := range prepared {
				_, perMsgData, stage, hdrErr := prepareRecipientHeaders(item.recipient)
				if hdrErr != nil {
					deleteNewRow(item.msgID, item.newMessage)
					refundPreparationFailure()
					outcome := relay.RecipientOutcome{Recipient: item.recipient}
					if stage == "header_did" {
						outcome.Err = fmt.Errorf("X-Atmos-Member-Did header: %w", hdrErr)
					} else {
						outcome.Err = fmt.Errorf("List-Unsubscribe header: %w", hdrErr)
					}
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=%s error=%v", member.DID, loghash.Recipient(item.recipient), stage, hdrErr)
					outcomes[item.outcomeIndex] = outcome
					continue
				}
				signer := relay.NewDualDomainSignerStrict(member.DKIMKeys, h.operatorKeys, member.Domain, h.cfg.OperatorDKIMDomain)
				signed, signErr := signer.Sign(strings.NewReader(string(perMsgData)))
				if signErr != nil {
					deleteNewRow(item.msgID, item.newMessage)
					refundPreparationFailure()
					outcomes[item.outcomeIndex] = relay.RecipientOutcome{Recipient: item.recipient, Err: fmt.Errorf("DKIM sign: %w", signErr)}
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=dkim error=%v", member.DID, loghash.Recipient(item.recipient), signErr)
					continue
				}
				outcome := relay.RecipientOutcome{Recipient: item.recipient, MsgID: item.msgID}
				h.metrics.MessagesByCategory.WithLabelValues(category.MetricLabel()).Inc()
				entry := &relay.QueueEntry{
					ID:           item.msgID,
					From:         item.verpFrom,
					To:           relay.NewRecipientFromEmail(item.recipient),
					Data:         signed,
					MemberDID:    member.DID,
					SenderDomain: member.Domain,
					ScheduledFor: scheduledFor,
				}
				if item.needsCredit {
					creditBatch = append(creditBatch, entry)
					billedBatchCount++
					outcomes[item.outcomeIndex] = outcome
					continue
				}
				// An earlier attempt already accepted and charged this PDS
				// recipient. Never deliver it twice: a queued or delivered
				// row just reports success, and a failed row is re-enqueued
				// without another charge.
				if item.existingStatus != relaystore.MsgFailed {
					outcomes[item.outcomeIndex] = outcome
					continue
				}
				if enqErr := h.queue.Enqueue(entry); enqErr != nil {
					outcome.Err = fmt.Errorf("queue.enqueue: %w", enqErr)
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=enqueue msg_id=%d error=%v",
						member.DID, loghash.Recipient(item.recipient), item.msgID, enqErr)
				}
				outcomes[item.outcomeIndex] = outcome
			}
		} else {
			for index := range deliverable {
				send(index, nil)
			}
		}
	} else {
		// One worker owns each domain's connection and sends its recipients in order.
		groups := map[string][]int{}
		var domains []string
		for index, recipient := range deliverable {
			domain := strings.ToLower(recipientDomain(recipient))
			if len(groups[domain]) == 0 {
				domains = append(domains, domain)
			}
			groups[domain] = append(groups[domain], index)
		}
		var workers sync.WaitGroup
		slots := make(chan struct{}, pdsDeliveryConcurrency)
		for _, domain := range domains {
			slots <- struct{}{}
			workers.Go(func() {
				defer func() { <-slots }()
				var delivery relay.PDSDeliveryDomain
				defer delivery.Close()
				for _, index := range groups[domain] {
					send(index, &delivery)
				}
			})
		}
		workers.Wait()
	}

	if len(creditBatch) > 0 {
		// Use an opaque Relay ID, independent of sender-controlled headers.
		// All recipient entries share one durable settlement and its retries.
		// The read-only precheck runs before any spool copy is written;
		// the transactional reservation inside EnqueueCreditBatch stays
		// authoritative when submissions race. Only recipients that still
		// need a charge count against the budget.
		if billedBatchCount == 0 {
			// Every entry was already accepted and charged on an earlier
			// attempt, so enqueue them without a new acceptance row.
			for _, entry := range creditBatch {
				if enqErr := h.queue.Enqueue(entry); enqErr != nil {
					log.Printf("smtp.recipient_failed: did=%s recipient=%s stage=enqueue msg_id=%d error=%v",
						member.DID, loghash.Recipient(entry.To.Email), entry.ID, enqErr)
				}
			}
		} else {
			err := h.queue.EnqueueCreditBatch(creditBatch, creditMessageID, func() error {
				return h.store.CheckCreditBudget(ctx, member.DID, int64(billedBatchCount), time.Now().UTC(), *h.creditPolicy)
			}, func() (bool, error) {
				// AcceptedAt stays zero: the store stamps it after the insert
				// acquires SQLite's writer lock, so the rollout deadline and
				// budget checks see the time the charge actually commits.
				return h.store.ReserveCreditUsageCharged(ctx, relaystore.CreditUsage{
					MessageID: creditMessageID, PayerDID: member.DID,
					RecipientCount: int64(billedBatchCount),
				}, *h.creditPolicy)
			})
			if err != nil {
				return nil, creditRejectionError(err, 0, 0, len(creditBatch))
			}
		}
		for _, entry := range creditBatch {
			// Record unsubscribe-suppression bypasses once the batch is
			// accepted, matching the unbilled Enqueue path above.
			recordBypass(entry.To.Email)
			// Increment lifetime sends only for rows this attempt inserted,
			// matching the ordinary enqueue path: a retried PDS submission
			// reuses the earlier attempt's row.
			if !newMessageIDs[entry.ID] {
				continue
			}
			if err := h.store.IncrementSendCount(ctx, member.DID); err != nil {
				log.Printf("smtp.send_count_increment_error: did=%s msg_id=%d error=%v", member.DID, entry.ID, err)
			}
		}
	}

	// Report the deliverable-recipient count as attempted volume, including
	// recipients that failed to queue.
	emitRelayAttemptEvent(ctx, h.store, h.ospreyEmitter, member, len(deliverable), contentFP)

	// Record attempted volume and successful bypasses together. Disabled/nil Sentinel
	// hooks are safe and do not reject accepted submissions.
	h.sentinel.RecordSubmissionWithBypasses(ctx, member.DID, len(deliverable), int(suppressionBypasses.Load()), contentFP)
	for _, recipient := range deliverable {
		h.sentinel.RecordRecipientAttempt(ctx, member.DID, recipient)
	}

	return outcomes, nil
}
