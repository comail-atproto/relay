// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/mail"
	"os"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Provisioning checks ownership and plan before DNS can contain these keys.
// Sending also requires current sending DNS. Inbox must bind the exact claim
// in both cases; an alias-sender answer alone does not authorize provisioning.
type inboxDomainSigningRequest struct {
	DID     string `json:"did"`
	Domain  string `json:"domain"`
	ClaimID string `json:"claim_id"`
	Purpose string `json:"purpose"`
}

type inboxDomainSigningResponse struct {
	Decision string `json:"decision"`
}

func (h *submissionHandler) authorizeInboxDomainSigning(ctx context.Context, did, domain, claim, purpose string) error {
	outcome := "error"
	defer func() {
		if h.metrics == nil || h.metrics.InboxDomainSigning == nil {
			return
		}
		switch purpose {
		case "provision":
			h.metrics.InboxDomainSigning.WithLabelValues("authorize_provision", outcome).Inc()
		case "send":
			h.metrics.InboxDomainSigning.WithLabelValues("authorize_send", outcome).Inc()
		}
	}()
	if h.inboxDomainSigning == nil {
		return errInboxAliasSenderUnavailable
	}
	var out inboxDomainSigningResponse
	if err := h.inboxDomainSigning.Call(ctx, "AuthorizeDomainSigning", inboxDomainSigningRequest{DID: did, Domain: domain, ClaimID: claim, Purpose: purpose}, &out); err != nil {
		return errInboxAliasSenderUnavailable
	}
	switch out.Decision {
	case "allow":
		outcome = "success"
		return nil
	case "refuse":
		outcome = "refused"
		return admin.ErrInboxDomainNotAuthorized
	default:
		return errInboxAliasSenderUnavailable
	}
}

func (h *submissionHandler) configureInboxDomainSigning(cfg *RelayConfig) error {
	if cfg.InboxDomainSigningSocket == "" && cfg.InboxDomainSigningTokenFile == "" && cfg.InboxDomainProvisionTokenFile == "" {
		return nil
	}
	if cfg.InboxDomainSigningSocket == "" || cfg.InboxDomainSigningTokenFile == "" || cfg.InboxDomainProvisionTokenFile == "" || h.inboxAliasSenders == nil {
		return errors.New("inbox domain signing needs its authority socket, authority credential, provisioning credential and alias-sender authority")
	}
	provision, err := os.ReadFile(cfg.InboxDomainProvisionTokenFile)
	if err != nil {
		return errors.New("inbox domain provisioning credential unavailable")
	}
	defer clear(provision)
	token := strings.TrimSpace(string(provision))
	if err := admin.ValidateInboxDomainProvisionToken(token, cfg.AdminToken, cfg.AdminTokenPrev); err != nil {
		return err
	}

	authority, err := os.ReadFile(cfg.InboxDomainSigningTokenFile)
	if err != nil {
		return errors.New("inbox domain signing authority credential unavailable")
	}
	defer clear(authority)
	authorityToken := strings.TrimSpace(string(authority))
	if authorityToken == token || authorityToken == cfg.AdminToken || authorityToken == cfg.AdminTokenPrev {
		return errors.New("inbox domain signing authority needs a separate credential")
	}
	wire, err := appcontrol.NewClient(cfg.InboxDomainSigningSocket, "inbox-domain-signing", authorityToken, 5*time.Second, nil)
	if err != nil {
		return err
	}
	h.inboxDomainSigning = wire
	h.inboxDomainProvisionToken = token
	return nil
}

func (h *submissionHandler) inboxDomainMember(ctx context.Context, actor, sender string) (*relay.MemberWithDomains, error) {
	domain := strings.ToLower(recipientDomain(sender))
	claim, err := h.store.InboxDomainClaim(ctx, actor, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errInboxAliasSenderRefused
	}
	if err != nil {
		return nil, errInboxAliasSenderUnavailable
	}
	if err := h.checkInboxDomainSender(ctx, actor, sender, claim, ""); err != nil {
		return nil, err
	}
	keys, err := h.store.GetInboxDomainSigningKeys(ctx, actor, domain, claim)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errInboxAliasSenderRefused
	}
	if err != nil {
		return nil, errInboxAliasSenderUnavailable
	}
	signing, err := relay.DKIMKeysFromStored(keys.Selector, keys.RSA, keys.Ed)
	if err != nil {
		return nil, errInboxAliasSenderUnavailable
	}
	first, err := h.store.InboxDeliverySender(ctx, actor)
	if err != nil {
		return nil, errInboxAliasSenderUnavailable
	}
	member, err := h.inboxDomainMemberInfo(ctx, actor, domain, first)
	if err != nil {
		return nil, err
	}
	member.Domains[0].DKIMKeys = signing
	member.Domains[0].DKIMSelector = keys.Selector
	return member, nil
}

func (h *submissionHandler) inboxDomainMemberInfo(ctx context.Context, actor, domain string, first time.Time) (*relay.MemberWithDomains, error) {
	_, start, err := h.store.GetDomainWarmingState(ctx, actor, domain)
	if err != nil {
		return nil, errInboxAliasSenderUnavailable
	}
	member, err := h.Lookup(ctx, actor)
	if err != nil {
		return nil, err
	}
	if member == nil {
		hourly, daily := h.rateLimiter.CapacityLimits()
		member = &relay.MemberWithDomains{
			DID: actor, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
			HourlyLimit: hourly, DailyLimit: daily, CreatedAt: first,
		}
	}
	info := relay.DomainInfo{Domain: domain, CreatedAt: first, WarmStartAt: start}
	for _, existing := range member.Domains {
		if existing.Domain == domain {
			info.CreatedAt = existing.CreatedAt
			info.WarmingOverride = existing.WarmingOverride
			info.HourlyLimitOverride = existing.HourlyLimitOverride
			info.DailyLimitOverride = existing.DailyLimitOverride
		}
	}
	member.Domains = []relay.DomainInfo{info}
	return member, nil
}

func (h *submissionHandler) checkInboxDomainSender(ctx context.Context, did, sender, claim, selector string) error {
	if err := h.authorizeInboxActor(ctx, did); err != nil {
		return err
	}
	domain := strings.ToLower(recipientDomain(sender))
	current, err := h.store.InboxDomainClaim(ctx, did, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return errInboxAliasSenderRefused
	}
	if err != nil {
		return errInboxAliasSenderUnavailable
	}
	if h.cfg == nil || h.cfg.PDSHostedDomainOwner == "" {
		return errInboxAliasSenderUnavailable
	}
	// Inbox sends use the operator's relay authorization, as hosted mailbox
	// sends do. The custom domain still has its own pause and control checks.
	checkOperator := authoritativeMemberSafetyPolicyCheck(h.accounts, h.ospreyEnforcer, memberSafetyPolicyDeps{labels: h.labelChecker})
	if err := checkOperator(ctx, h.cfg.PDSHostedDomainOwner, ""); err != nil {
		return err
	}
	if current != claim {
		return errInboxAliasSenderUnavailable
	}
	if err := h.authorizeInboxDomainSigning(ctx, did, domain, claim, "send"); err != nil {
		if errors.Is(err, admin.ErrInboxDomainNotAuthorized) {
			return errInboxAliasSenderRefused
		}
		return err
	}
	if h.inboxAliasSenders == nil {
		return errInboxAliasSenderUnavailable
	}
	if err := authorizeInboxAliasSender(ctx, h.inboxAliasSenders, did, sender); err != nil {
		return err
	}
	if err := h.senderDomainControlErr(ctx, did, domain); err != nil {
		return err
	}
	_, reason, paused, err := h.store.GetDomainPauseInfo(ctx, domain)
	if err != nil {
		return errInboxAliasSenderUnavailable
	}
	if paused {
		return h.domainPausedRejection(ctx, did, domain, reason)
	}
	// Reload after the authority calls so a released claim or rotated key cannot
	// authorize bytes signed with the old selector.
	keys, err := h.store.GetInboxDomainSigningKeys(ctx, did, domain, claim)
	if errors.Is(err, sql.ErrNoRows) {
		current, readErr := h.store.InboxDomainClaim(ctx, did, domain)
		if readErr == nil && current != claim || readErr != nil && !errors.Is(readErr, sql.ErrNoRows) {
			return errInboxAliasSenderUnavailable
		}
		return errInboxAliasSenderRefused
	}
	if err != nil {
		return errInboxAliasSenderUnavailable
	}
	if selector != "" && keys.Selector != selector {
		return errInboxAliasSenderUnavailable
	}
	return nil
}

func (h *submissionHandler) authorizeInboxDomainRelease(ctx context.Context, entry *relay.QueueEntry) error {
	message, err := mail.ReadMessage(bytes.NewReader(entry.Data))
	if err != nil {
		return errInboxAliasSenderRefused
	}
	from, err := message.Header.AddressList("From")
	if err != nil || len(from) != 1 || !strings.EqualFold(recipientDomain(from[0].Address), entry.SenderDomain) || entry.InboxSigningClaim == "" || entry.InboxSigningSelector == "" {
		return errInboxAliasSenderRefused
	}
	return h.checkInboxDomainSender(ctx, entry.MemberDID, from[0].Address, entry.InboxSigningClaim, entry.InboxSigningSelector)
}
