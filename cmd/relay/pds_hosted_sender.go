// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"database/sql"
	"errors"
	"net/mail"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Resolve the signing keys from the configured domain owner. The authenticated
// Inbox allocation and claimed PDS record independently identify the mailbox.
func (h *submissionHandler) lookupPDSActor(ctx context.Context, actor string, mailboxes []string) (*relay.MemberWithDomains, bool, error) {
	if h.inboxDomainSigning != nil && len(mailboxes) != 1 {
		return nil, false, errInvalidPDSSender
	}
	if h.cfg == nil || h.cfg.PDSHostedDomainOwner == "" || len(mailboxes) == 0 {
		member, err := h.Lookup(ctx, actor)
		return member, false, err
	}
	if len(mailboxes) != 1 {
		return nil, false, errInvalidPDSSender
	}
	address, err := mail.ParseAddress(mailboxes[0])
	if err != nil || address.Name != "" || address.Address != mailboxes[0] || !strings.HasSuffix(address.Address, "@comail.at") {
		return nil, false, errInvalidPDSSender
	}
	if err := h.authorizeInboxSender(ctx, actor); err != nil {
		return nil, false, err
	}
	owner, err := h.Lookup(ctx, h.cfg.PDSHostedDomainOwner)
	if err != nil || owner == nil {
		return nil, false, err
	}
	if owner.DID != h.cfg.PDSHostedDomainOwner {
		return nil, false, errInvalidPDSSender
	}
	for _, domain := range owner.Domains {
		if domain.Domain == "comail.at" {
			return &relay.MemberWithDomains{DID: actor, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard, Domains: []relay.DomainInfo{domain}}, true, nil
		}
	}
	return nil, false, errInvalidPDSSender
}

func (h *submissionHandler) authorizeInboxSender(ctx context.Context, actor string) error {
	owner := h.cfg.PDSHostedDomainOwner
	if owner == "" {
		return errInvalidPDSSender
	}
	checkDomain := authoritativeMemberSafetyPolicyCheck(h.accounts, h.ospreyEnforcer, memberSafetyPolicyDeps{labels: h.labelChecker, domainControlCheck: h.senderDomainControlErr})
	if err := checkDomain(ctx, owner, "comail.at"); err != nil {
		return err
	}
	return h.authorizeInboxActor(ctx, actor)
}

// authorizeInboxActor checks the Inbox sender's own account state, without
// the comail.at signing domain.
func (h *submissionHandler) authorizeInboxActor(ctx context.Context, actor string) error {
	state, err := h.accounts.GetMemberPolicyContext(ctx, actor, "")
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		if state == nil || state.DeletionPending {
			return &memberSafetyPolicyError{reason: "account_inactive"}
		}
		switch state.Status {
		case relaystore.StatusActive, relaystore.StatusPending, relaystore.StatusNoDomain, relaystore.StatusEmailUnverified:
		default:
			return &memberSafetyPolicyError{reason: "account_inactive"}
		}
	}
	if h.ospreyEnforcer != nil {
		policy, err := h.ospreyEnforcer.GetPolicyAuthoritative(ctx, actor)
		if err != nil {
			return err
		}
		if relay.PolicyBlocksAccount(policy, relaystore.AccountClassStandard) {
			return &memberSafetyPolicyError{reason: "osprey_policy_blocked"}
		}
	}
	err = h.store.CheckInboxDeliverySender(ctx, actor)
	if errors.Is(err, relaystore.ErrInboxSenderSuspended) {
		return &memberSafetyPolicyError{reason: "account_inactive", err: err}
	}
	return err
}

func (h *submissionHandler) releaseAuthorizer(memberSafetyPolicyCheck func(context.Context, string, string) error) relay.ReleaseAuthorizer {
	return func(ctx context.Context, entry *relay.QueueEntry) error {
		// Operator warmup uses the deployment sender allowlist rather than
		// member domain authorization.
		if strings.HasPrefix(entry.MemberDID, "did:operator:") {
			return nil
		}
		senderDomain := entry.SenderDomain
		if senderDomain == "" && entry.ID != 0 {
			// Old spool entries lack SenderDomain; recover it from the durable
			// message's authenticated From address.
			msg, err := h.store.GetMessage(ctx, entry.ID)
			if err != nil {
				return &relay.ReleaseAuthorizationError{Temporary: true, Reason: "sender_domain_unavailable", Err: err}
			}
			senderDomain = recipientDomain(msg.FromAddr)
			entry.SenderDomain = senderDomain
		}
		if senderDomain == "" {
			return &relay.ReleaseAuthorizationError{Temporary: true, Reason: "sender_domain_unavailable"}
		}
		var err error
		if entry.IsInboxPDS() {
			// Only an alias that Inbox authorized for this submission may use
			// a domain other than comail.at, and never comail.at itself.
			if entry.IsInboxAlias() == (senderDomain == "comail.at") {
				return &relay.ReleaseAuthorizationError{Reason: "invalid_inbox_domain"}
			}
			if entry.IsInboxAlias() {
				// An alias is signed with the member's own domain keys, so the
				// comail.at signing domain's state does not apply to it.
				if h.inboxDomainSigning != nil {
					err = h.authorizeInboxDomainRelease(ctx, entry)
				} else {
					err = h.authorizeInboxActor(ctx, entry.MemberDID)
					if err == nil {
						err = memberSafetyPolicyCheck(ctx, entry.MemberDID, senderDomain)
					}
				}
			} else {
				err = h.authorizeInboxSender(ctx, entry.MemberDID)
			}
		} else {
			err = memberSafetyPolicyCheck(ctx, entry.MemberDID, senderDomain)
		}
		if err == nil {
			return nil
		}
		var policyErr *memberSafetyPolicyError
		if errors.As(err, &policyErr) {
			return &relay.ReleaseAuthorizationError{Temporary: policyErr.temporary, Reason: policyErr.reason, Err: err}
		}
		return &relay.ReleaseAuthorizationError{Temporary: !pdsPermanentError(err), Reason: "authorization_unavailable", Err: err}
	}
}
