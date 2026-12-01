// SPDX-License-Identifier: AGPL-3.0-or-later
package appcontrol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestRelayOperatorContractHasNoInboxMethods(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	verifier, _ := sessions.NewVerifier([]byte("synthetic-operator-key-000000000000000"))
	server, _ := NewServer("operator", testToken, StoreErrors())
	RegisterOperatorStore(server, store, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	for _, name := range []string{"ListWaitlist", "CreateInboxMailbox", "DeleteInboxMailbox", "UpdateReservedInboxMailbox", "GetInboxMailboxByID", "ListInboxMailboxesFiltered", "ResolveInboxAddressByDID", "ResolveInboxDIDByAddress"} {
		if err := wire.RequireMethods(context.Background(), name); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Relay advertises Inbox %s: %v", name, err)
		}
	}
}

func TestRelayOperatorContractHasNoAccountMethods(t *testing.T) {
	server, _ := NewServer("operator", testToken, StoreErrors())
	RegisterOperatorStore(server, nil, nil)
	RegisterOperatorRuntime(server, nil, nil)
	verifier, err := sessions.NewVerifier([]byte("synthetic-operator-key-000000000000000"))
	if err != nil {
		t.Fatal(err)
	}
	if err := server.RequireOperatorSessions(verifier, &privateOperatorStore{}); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()

	for _, name := range []string{
		"StartOperatorLogin", "RefreshOperatorSession", "OperatorRole", "RegenerateKey",
		"DeleteMember", "DeleteMemberDomain", "GrantFoundingMemberAudited",
		"SetMemberAccountClassAudited", "UpdateMemberStatus", "SetMemberLimits", "ResetMemberLimits",
		"SetDomainLimits", "ResetDomainLimits", "GetMemberDomainCapacity", "SetMemberDomainCapAudited",
		"GetMember", "GetMemberWithDomains", "GetDomainInboundStateForOwner", "ListMemberDomains",
		"ListFoundingMembers", "ListKnownHandleDIDs", "ListNewsletterSubscribers",
		"ListMembersWithDomains", "ListMembersWithDomainsByDIDs", "ListMembersWithDomainsFiltered",
		"ListMembersWithDomainsFilteredPage", "ListSuspendedMembersWithDomainsPage",
	} {
		if err := wire.RequireMethods(t.Context(), name); !errors.Is(err, ErrUnsupported) {
			t.Errorf("account method %s: %v, want unsupported", name, err)
		}
	}
}
