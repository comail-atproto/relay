// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// newAliasWiringStore opens an isolated, fully migrated store.
func newAliasWiringStore(t *testing.T) *relaystore.Store {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	seedInboundOwner(t, store, "did:plc:alice", "alias.example")
	return store
}

func TestAliasResolver_HitReturnsTargetCaseInsensitive(t *testing.T) {
	store := newAliasWiringStore(t)
	ctx := context.Background()

	created, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "real@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}

	resolver := newAliasResolver(store)
	target, id, did, _, _, ok := resolver(ctx, "Shop", "ALIAS.example")
	if !ok {
		t.Fatal("expected resolver hit for enabled alias (case-insensitive)")
	}
	if target != "real@inbox.example" {
		t.Errorf("target: got %q want real@inbox.example", target)
	}
	if id != created.ID {
		t.Errorf("alias id: got %d want %d", id, created.ID)
	}
	if did != "did:plc:alice" {
		t.Errorf("owner did: got %q want did:plc:alice", did)
	}
}

func TestAliasResolver_RevokedAndUnknownIdenticalMiss(t *testing.T) {
	store := newAliasWiringStore(t)
	ctx := context.Background()

	created, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "gone", "alias.example", "real@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}
	if err := relaystoretest.RevokeAlias(ctx, store, "did:plc:alice", created.ID); err != nil {
		t.Fatalf("RevokeAlias: %v", err)
	}

	resolver := newAliasResolver(store)
	rt, rid, rdid, _, _, rok := resolver(ctx, "gone", "alias.example")
	ut, uid, udid, _, _, uok := resolver(ctx, "never-existed", "alias.example")

	if rok || uok {
		t.Fatalf("revoked ok=%v unknown ok=%v; want both false", rok, uok)
	}
	if rt != ut || rid != uid || rdid != udid {
		t.Errorf("revoked miss (%q,%d,%q) differs from unknown miss (%q,%d,%q) — existence oracle",
			rt, rid, rdid, ut, uid, udid)
	}
	if rt != "" || rid != 0 || rdid != "" {
		t.Errorf("miss must be zero-valued, got (%q,%d,%q)", rt, rid, rdid)
	}
}

func TestAliasResolver_UnknownAddressFailsClosed(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	defer store.Close()

	resolver := newAliasResolver(store)
	target, id, did, _, _, ok := resolver(context.Background(), "shop", "alias.example")
	if ok {
		t.Fatal("resolver must miss for an unknown address")
	}
	if target != "" || id != 0 || did != "" {
		t.Errorf("unknown-address miss must be zero-valued, got (%q,%d,%q)", target, id, did)
	}
}

func TestAliasForwardedTouch_StampsLastForwarded(t *testing.T) {
	store := newAliasWiringStore(t)
	ctx := context.Background()

	created, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "real@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}

	touch := newAliasForwardedTouch(store)
	touch(ctx, created.ID)

	aliases, err := store.ListAliasesByMember(ctx, "did:plc:alice")
	if err != nil {
		t.Fatalf("ListAliasesByMember: %v", err)
	}
	if len(aliases) != 1 {
		t.Fatalf("got %d aliases, want 1", len(aliases))
	}
	if aliases[0].LastForwardedAt.IsZero() {
		t.Error("LastForwardedAt should be stamped after touch")
	}

	touch(ctx, 999999)
}

func TestAliasResolver_CatchAllResolution(t *testing.T) {
	store := newAliasWiringStore(t)
	ctx := context.Background()

	exact, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "exact@inbox.example")
	if err != nil {
		t.Fatalf("create exact: %v", err)
	}
	catch, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", relaystore.CatchAllLocalpart, "alias.example", "catch@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}

	resolver := newAliasResolver(store)

	target, id, _, _, _, ok := resolver(ctx, "shop", "alias.example")
	if !ok || target != "exact@inbox.example" || id != exact.ID {
		t.Fatalf("exact must win: ok=%v target=%q id=%d want exact@inbox.example/%d", ok, target, id, exact.ID)
	}

	target, id, _, _, _, ok = resolver(ctx, "anything", "alias.example")
	if !ok || target != "catch@inbox.example" || id != catch.ID {
		t.Fatalf("catch-all must route: ok=%v target=%q id=%d want catch@inbox.example/%d", ok, target, id, catch.ID)
	}

	target, id, _, _, _, ok = resolver(ctx, "ghost", "nowhere.example")
	if ok || target != "" || id != 0 {
		t.Fatalf("miss must be zero-valued: ok=%v target=%q id=%d", ok, target, id)
	}
}

// newWebhookWiringStore opens an isolated migrated store.
func newWebhookWiringStore(t *testing.T) *relaystore.Store {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	seedInboundOwner(t, store, "did:plc:alice", "alias.example")
	return store
}

func TestAliasResolver_RouteResolvesWebhook(t *testing.T) {
	store := newWebhookWiringStore(t)
	ctx := context.Background()

	epID, _, err := store.CreateInboundWebhookEndpoint(ctx, &relaystore.InboundWebhookEndpoint{
		OwnerDID:    "did:plc:alice",
		URL:         "https://forum.example/hooks/inbound",
		PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}

	route := &relaystore.InboundRoute{
		OwnerDID:          "did:plc:alice",
		MatchLocalpart:    "shop",
		MatchDomain:       "alias.example",
		WebhookEndpointID: epID,
	}
	routeID, err := relaystoretest.CreateInboundRoute(ctx, store, route)
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	resolver := newAliasResolver(store)
	target, id, did, targetType, webhookEndpointID, ok := resolver(ctx, "shop", "alias.example")
	if !ok {
		t.Fatal("expected resolver hit for active route")
	}
	if target != "" {
		t.Errorf("target (email): got %q want empty (routes return no email target)", target)
	}
	if id != routeID {
		t.Errorf("id (route id): got %d want %d", id, routeID)
	}
	if did != "did:plc:alice" {
		t.Errorf("owner did: got %q want did:plc:alice", did)
	}
	if targetType != "webhook" {
		t.Errorf("targetType: got %q want webhook", targetType)
	}
	if webhookEndpointID != epID {
		t.Errorf("webhookEndpointID: got %d want %d", webhookEndpointID, epID)
	}
}

func TestAliasResolver_RouteCatchAllResolves(t *testing.T) {
	store := newWebhookWiringStore(t)
	ctx := context.Background()

	epID, _, err := store.CreateInboundWebhookEndpoint(ctx, &relaystore.InboundWebhookEndpoint{
		OwnerDID:    "did:plc:alice",
		URL:         "https://forum.example/hooks/inbound",
		PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}

	route := &relaystore.InboundRoute{
		OwnerDID:          "did:plc:alice",
		MatchLocalpart:    relaystore.CatchAllLocalpart,
		MatchDomain:       "alias.example",
		WebhookEndpointID: epID,
	}
	routeID, err := relaystoretest.CreateInboundRoute(ctx, store, route)
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	resolver := newAliasResolver(store)
	target, id, did, targetType, endpointID, ok := resolver(ctx, "anything", "alias.example")
	if !ok {
		t.Fatal("expected catch-all route hit")
	}
	if target != "" || id != routeID || did != "did:plc:alice" || targetType != "webhook" || endpointID != epID {
		t.Errorf("catch-all route: target=%q id=%d did=%q targetType=%q endpoint=%d", target, id, did, targetType, endpointID)
	}
}

func TestAliasResolver_ExactEmailBeatsRoute(t *testing.T) {
	store := newWebhookWiringStore(t)
	ctx := context.Background()

	alias, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "real@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}

	epID, _, err := store.CreateInboundWebhookEndpoint(ctx, &relaystore.InboundWebhookEndpoint{
		OwnerDID:    "did:plc:alice",
		URL:         "https://forum.example/hooks/inbound",
		PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	route := &relaystore.InboundRoute{
		OwnerDID:          "did:plc:alice",
		MatchLocalpart:    relaystore.CatchAllLocalpart,
		MatchDomain:       "alias.example",
		WebhookEndpointID: epID,
	}
	if _, err := relaystoretest.CreateInboundRoute(ctx, store, route); err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	resolver := newAliasResolver(store)
	target, id, did, targetType, _, ok := resolver(ctx, "shop", "alias.example")
	if !ok {
		t.Fatal("expected resolver hit")
	}
	if target != "real@inbox.example" {
		t.Errorf("target: got %q want real@inbox.example (email alias wins)", target)
	}
	if id != alias.ID {
		t.Errorf("id: got %d want %d (email alias id, not route id)", id, alias.ID)
	}
	if did != "did:plc:alice" {
		t.Errorf("did: got %q want did:plc:alice", did)
	}
	if targetType != "email" {
		t.Errorf("targetType: got %q want email (email alias, not route)", targetType)
	}

	var endpointID int64
	target, id, _, targetType, endpointID, ok = resolver(ctx, "other", "alias.example")
	if !ok || target != "" || targetType != "webhook" || endpointID != epID || id == 0 {
		t.Fatalf("catch-all route must resolve for 'other': ok=%v target=%q targetType=%q endpoint=%d id=%d",
			ok, target, targetType, endpointID, id)
	}
}

func TestAliasResolver_EmailAlias_IgnoresRetiredForwardingFlag(t *testing.T) {
	// Retired environment settings must not disable active aliases.
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	seedInboundOwner(t, store, "did:plc:alice", "alias.example")
	ctx := context.Background()

	if _, err := relaystoretest.CreateAlias(ctx, store, "did:plc:alice", "shop", "alias.example", "real@inbox.example"); err != nil {
		t.Fatalf("CreateAlias (table must exist under #1545 even with flag off): %v", err)
	}

	resolver := newAliasResolver(store)
	if target, _, owner, _, _, ok := resolver(ctx, "shop", "alias.example"); !ok || target != "real@inbox.example" || owner != "did:plc:alice" {
		t.Error("active alias must resolve despite the retired flag")
	}
}
