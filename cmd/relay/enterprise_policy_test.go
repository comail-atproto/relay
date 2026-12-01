// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestOspreyPolicyBlockForAccountClassOnlyExemptsDomainSpray(t *testing.T) {
	cases := []struct {
		name    string
		class   string
		policy  *relay.LabelPolicy
		blocked bool
	}{
		{"standard domain spray is blocked", relaystore.AccountClassStandard, &relay.LabelPolicy{DomainSpraySuspended: true}, true},
		{"enterprise domain spray is allowed", relaystore.AccountClassEnterprise, &relay.LabelPolicy{DomainSpraySuspended: true}, false},
		{"enterprise generic suspension remains blocked", relaystore.AccountClassEnterprise, &relay.LabelPolicy{Suspended: true}, true},
		{"enterprise combined suspension remains blocked", relaystore.AccountClassEnterprise, &relay.LabelPolicy{Suspended: true, DomainSpraySuspended: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := relay.PolicyBlocksAccount(tc.policy, tc.class); got != tc.blocked {
				t.Errorf("relay.PolicyBlocksAccount(%+v, %q) = %v, want %v", tc.policy, tc.class, got, tc.blocked)
			}
		})
	}
}

func TestBuildSendAuthMemberCarriesAccountClass(t *testing.T) {
	mwd := &relay.MemberWithDomains{
		DID:          "did:plc:enterprisepropagation",
		AccountClass: relaystore.AccountClassEnterprise,
	}
	member := buildSendAuthMember(mwd, &relay.DomainInfo{Domain: "community.example"})
	if member.AccountClass != relaystore.AccountClassEnterprise {
		t.Errorf("AccountClass = %q, want enterprise", member.AccountClass)
	}
}
