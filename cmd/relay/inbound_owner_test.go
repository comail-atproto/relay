// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func seedInboundOwner(t *testing.T, store *relaystore.Store, did, domain string) {
	t.Helper()
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if domain != "" {
		if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{DID: did, Domain: domain, CreatedAt: now, APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "atmos1"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAliasResolverRequiresCurrentActiveOwner(t *testing.T) {
	for _, kind := range []string{"alias", "webhook"} {
		for _, state := range []string{"active", "suspended", "deleted", "missing-domain", "reassigned-domain"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				store, err := preparedCommandStore(t)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { store.Close() })
				const did, domain = "did:plc:alice", "alias.example"
				seedInboundOwner(t, store, did, "")
				if state == "deleted" {
					if err := relaystoretest.DeleteMember(t.Context(), store, did); err != nil {
						t.Fatal(err)
					}
				} else if state == "suspended" {
					if err := relaystoretest.UpdateMemberStatus(t.Context(), store, did, relaystore.StatusSuspended, "test"); err != nil {
						t.Fatal(err)
					}
				}
				owner := did
				if state == "reassigned-domain" {
					owner = "did:plc:bob"
					seedInboundOwner(t, store, owner, "")
				}
				if state != "missing-domain" && state != "deleted" {
					if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{DID: owner, Domain: domain, CreatedAt: time.Now().UTC(), APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "atmos1"}); err != nil {
						t.Fatal(err)
					}
				}
				// Stale records can outlive the authorization context they were created with.
				if kind == "alias" {
					if _, err := relaystoretest.CreateAlias(t.Context(), store, did, "shop", domain, "real@inbox.example"); err != nil {
						t.Fatal(err)
					}
				} else {
					endpoint, _, err := store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: "https://forum.example/hooks/inbound"})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := relaystoretest.CreateInboundRoute(t.Context(), store, &relaystore.InboundRoute{OwnerDID: did, MatchLocalpart: "shop", MatchDomain: domain, WebhookEndpointID: endpoint}); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "alias" && state == "reassigned-domain" {
					// An unauthorized exact alias must not fall through to another owner's route.
					endpoint, _, err := store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: owner, URL: "https://forum.example/hooks/inbound"})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := relaystoretest.CreateInboundRoute(t.Context(), store, &relaystore.InboundRoute{OwnerDID: owner, MatchLocalpart: "*", MatchDomain: domain, WebhookEndpointID: endpoint}); err != nil {
						t.Fatal(err)
					}
				}
				target, id, resolvedOwner, targetType, endpoint, ok := newAliasResolver(store)(t.Context(), "shop", domain)
				if state == "active" {
					if !ok || resolvedOwner != did {
						t.Fatalf("active owner did not resolve: ok=%v owner=%q", ok, resolvedOwner)
					}
					return
				}
				if ok || target != "" || id != 0 || resolvedOwner != "" || targetType != "" || endpoint != 0 {
					t.Fatalf("unauthorized record resolved: ok=%v owner=%q id=%d", ok, resolvedOwner, id)
				}
			})
		}
	}
}
