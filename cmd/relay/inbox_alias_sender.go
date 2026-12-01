// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

type inboxAliasSenderRequest struct {
	DID    string `json:"did"`
	Sender string `json:"sender"`
}
type inboxAliasSenderResponse struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

var (
	errInboxAliasSenderRefused     = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "sender address is not authorized for this account"}
	errInboxAliasSenderUnavailable = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "sender authorization temporarily unavailable, please retry"}
)

// authorizeInboxAliasSender asks Inbox whether did may send as sender. Only an
// explicit allow authorizes. Any error, timeout or unknown answer is temporary.
func authorizeInboxAliasSender(ctx context.Context, wire *appcontrol.Client, did, sender string) error {
	var out inboxAliasSenderResponse
	if err := wire.Call(ctx, "AuthorizeAliasSender", inboxAliasSenderRequest{DID: did, Sender: sender}, &out); err != nil {
		log.Printf("pds.alias_sender: did=%s result=unavailable error=%v", loghash.ForLog(did), err)
		return errInboxAliasSenderUnavailable
	}
	switch out.Decision {
	case "allow":
		return nil
	case "refuse":
		log.Printf("pds.alias_sender: did=%s result=refused reason=authority", loghash.ForLog(did))
		return errInboxAliasSenderRefused
	}
	log.Printf("pds.alias_sender: did=%s result=unknown_decision", loghash.ForLog(did))
	return errInboxAliasSenderUnavailable
}

// inboxAliasMember returns the member record that signs an alias that Inbox
// authorized. The sender's domain must be a Builders domain of the same DID.
// Relay checks that first, so a domain the DID does not own is a lasting
// refusal even while Inbox is unavailable, and Inbox is not asked about it.
func (h *submissionHandler) inboxAliasMember(ctx context.Context, actor, sender string) (*relay.MemberWithDomains, error) {
	member, err := h.Lookup(ctx, actor)
	if err != nil {
		return nil, err
	}
	domain := sender[strings.LastIndexByte(sender, '@')+1:]
	owned := false
	if member != nil && member.DID == actor && !strings.EqualFold(domain, "comail.at") {
		for _, candidate := range member.Domains {
			owned = owned || strings.EqualFold(candidate.Domain, domain)
		}
	}
	if !owned {
		log.Printf("pds.alias_sender: did=%s result=refused reason=domain_not_owned", loghash.ForLog(actor))
		return nil, errInboxAliasSenderRefused
	}
	if err := authorizeInboxAliasSender(ctx, h.inboxAliasSenders, actor, sender); err != nil {
		return nil, err
	}
	return member, nil
}

// configureInboxAliasSender connects the Inbox alias-sender authority. With
// neither setting, Relay accepts only the exact Inbox mailbox as before.
func (h *submissionHandler) configureInboxAliasSender(cfg *RelayConfig) error {
	if cfg.InboxAliasSenderSocket == "" && cfg.InboxAliasSenderTokenFile == "" {
		return nil
	}
	if cfg.InboxAliasSenderSocket == "" || cfg.InboxAliasSenderTokenFile == "" || cfg.PDSHostedDomainOwner == "" {
		return errors.New("inbox alias senders need inboxAliasSenderSocket, inboxAliasSenderTokenFile and pdsHostedDomainOwner")
	}
	data, err := os.ReadFile(cfg.InboxAliasSenderTokenFile)
	if err != nil {
		return errors.New("inbox alias sender credential unavailable")
	}
	wire, err := appcontrol.NewClient(cfg.InboxAliasSenderSocket, "inbox-alias-sender", strings.TrimSpace(string(data)), 5*time.Second, nil)
	clear(data)
	if err != nil {
		return err
	}
	h.inboxAliasSenders = wire
	return nil
}
