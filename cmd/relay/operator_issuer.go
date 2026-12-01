// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// operatorRoleSource checks current operator membership for a DID. The
// relay's *relaystore.Store implements it with OperatorRole.
type operatorRoleSource interface {
	OperatorRole(ctx context.Context, did string) (string, error)
}

// relayOperatorIssuer issues the callback's operator handoff: it returns an
// absolute operator login URL with a User-Agent-bound FlowOperator ticket.
type relayOperatorIssuer struct {
	issuer  *sessions.Issuer
	roles   operatorRoleSource
	baseURL string
}

func newRelayOperatorIssuer(issuer *sessions.Issuer, roles operatorRoleSource, adminBaseURL string) *relayOperatorIssuer {
	return &relayOperatorIssuer{
		issuer:  issuer,
		roles:   roles,
		baseURL: strings.TrimRight(strings.TrimSpace(adminBaseURL), "/"),
	}
}

// IssueOperatorTicketWithUA mints the ticket and returns the absolute
// handoff URL. It fails closed (empty string) on an unwired issuer, an
// unset admin base URL, a role lookup error, or a DID that is not a
// current operator — the same contract the callback's fail-closed error
// path relies on.
func (i *relayOperatorIssuer) IssueOperatorTicketWithUA(ctx context.Context, did, ua string) string {
	if i.issuer == nil {
		log.Printf("operator.ticket.issuer_unconfigured: did_hash=%s", loghash.ForLog(did))
		return ""
	}
	if i.baseURL == "" {
		log.Printf("operator.ticket.admin_base_url_unset: did_hash=%s", loghash.ForLog(did))
		return ""
	}
	if i.roles == nil {
		log.Printf("operator.ticket.role_source_unconfigured: did_hash=%s", loghash.ForLog(did))
		return ""
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	role, err := i.roles.OperatorRole(rctx, did)
	if err != nil {
		log.Printf("operator.ticket.role_lookup_error: did_hash=%s err=%v", loghash.ForLog(did), err)
		return ""
	}
	if _, ok := operator.ParseRole(role); !ok {
		log.Printf("operator.ticket.not_an_operator: did_hash=%s", loghash.ForLog(did))
		return ""
	}
	tok, err := i.issuer.IssueWithTTL(did, "", "", ua, sessions.FlowOperator, sessions.OperatorTicketTTL)
	if err != nil {
		log.Printf("operator.ticket.issue_failed: did_hash=%s err=%v", loghash.ForLog(did), err)
		return ""
	}
	return i.baseURL + "/ui/auth/handoff?ticket=" + tok
}

func (i *relayOperatorIssuer) IssueOperatorTicket(ctx context.Context, did, ua string) string {
	return i.IssueOperatorTicketWithUA(ctx, did, ua)
}
