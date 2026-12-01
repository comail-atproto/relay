// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// AccountReader supplies account data for mail authorization and routing.
type AccountReader interface {
	GetMember(ctx context.Context, did string) (*relaystore.Member, error)
	GetMemberWithDomains(ctx context.Context, did string) (*relaystore.Member, []relaystore.MemberDomain, error)
	GetMemberByDomain(ctx context.Context, domain string) (*relaystore.Member, *relaystore.MemberDomain, error)
	IsDeletionPending(ctx context.Context, did string) (bool, error)
	GetMemberPolicyContext(ctx context.Context, did, domain string) (*relaystore.MemberPolicyContext, error)
	ListActiveAPIKeys(ctx context.Context, did string) ([]relaystore.APIKey, error)
	ActiveGrant(ctx context.Context, appDID, domain string) (relaystore.AppGrant, bool, error)
	ResolveAlias(ctx context.Context, localpart, domain string) (relaystore.Alias, bool, error)
	ResolveInboundRoute(ctx context.Context, localpart, domain string) (relaystore.InboundRoute, bool, error)
	GetDomainInboundRouting(ctx context.Context, domain string) (mode, forwardTo string, found bool, err error)
	ListMembers(ctx context.Context) ([]relaystore.Member, error)
}
