// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

type inboxRecipientRequest struct {
	Address string `json:"address"`
}
type inboxRecipientResponse struct {
	State string `json:"state"`
}

func lookupInboxRecipient(ctx context.Context, wire *appcontrol.Client, address string) (relay.InboxRecipientState, error) {
	var out inboxRecipientResponse
	if err := wire.Call(ctx, "ClassifyRecipient", inboxRecipientRequest{Address: address}, &out); err != nil {
		return "", err
	}
	switch relay.InboxRecipientState(out.State) {
	case relay.InboxRecipientUnenrolled, relay.InboxRecipientEligible, relay.InboxRecipientIneligible:
		return relay.InboxRecipientState(out.State), nil
	default:
		return "", errors.New("invalid Inbox recipient classification")
	}
}

func configureInboxRecipient(server *relay.InboundServer, cfg *RelayConfig) error {
	if cfg.InboxRecipientSocket == "" && cfg.InboxRecipientTokenFile == "" && cfg.InboxRecipientRouteDomain == "" && len(cfg.InboxRecipientDomains) == 0 {
		return nil
	}
	data, err := os.ReadFile(cfg.InboxRecipientTokenFile)
	if err != nil {
		return errors.New("inbox recipient credential unavailable")
	}
	wire, err := appcontrol.NewClient(cfg.InboxRecipientSocket, "inbox-recipient", strings.TrimSpace(string(data)), 5*time.Second, nil)
	if err != nil {
		return err
	}
	var route relay.DownstreamSMTPRoute
	for _, candidate := range cfg.DownstreamSMTPRoutes {
		if candidate.Domain == cfg.InboxRecipientRouteDomain {
			route = candidate
			break
		}
	}
	if route.Domain == "" {
		wire.Close()
		return errors.New("inbox recipient route must name an existing fixed SMTP route")
	}
	if err := server.SetInboxRecipientLookup(route, cfg.InboxRecipientDomains, func(ctx context.Context, address string) (relay.InboxRecipientState, error) {
		return lookupInboxRecipient(ctx, wire, address)
	}); err != nil {
		wire.Close()
		return err
	}
	return nil
}
