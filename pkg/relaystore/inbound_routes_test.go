// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCreateInboundRoute_HappyPath(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}

	r := &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "shop",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	}
	id, err := s.CreateInboundRoute(ctx, r)
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}
	if id == 0 {
		t.Error("id must be non-zero")
	}
	if r.ID != id {
		t.Errorf("r.ID = %d, want %d", r.ID, id)
	}
	if !r.Enabled {
		t.Error("new route must be enabled")
	}
	if r.CreatedAt.IsZero() {
		t.Error("CreatedAt not stamped")
	}
	if r.Revoked() {
		t.Error("new route must not be revoked")
	}
}

func TestCreateInboundRoute_DefaultCatchAllLocalpart(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	r := &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	}
	id, err := s.CreateInboundRoute(ctx, r)
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}
	if id == 0 {
		t.Error("id must be non-zero")
	}
	if r.MatchLocalpart != CatchAllLocalpart {
		t.Errorf("empty localpart must default to %q, got %q", CatchAllLocalpart, r.MatchLocalpart)
	}
}

func TestCreateInboundRoute_LowercasesLocalpartAndDomain(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	r := &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "Shop",
		MatchDomain:       "Example.COM",
		WebhookEndpointID: epID,
	}
	if _, err := s.CreateInboundRoute(ctx, r); err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}
	if r.MatchLocalpart != "shop" {
		t.Errorf("localpart = %q, want 'shop'", r.MatchLocalpart)
	}
	if r.MatchDomain != "example.com" {
		t.Errorf("domain = %q, want 'example.com'", r.MatchDomain)
	}
}

func TestCreateInboundRoute_RequiresFields(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	}); err == nil {
		t.Error("empty owner_did must be rejected")
	}
	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:owner",
		WebhookEndpointID: epID,
	}); err == nil {
		t.Error("empty match_domain must be rejected")
	}
}

func TestCreateInboundRoute_CrossDIDEndpointNotFound(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/webhook",
	})

	_, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:b",
		MatchLocalpart:    "shop",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	})
	if err != ErrInboundWebhookEndpointNotFound {
		t.Errorf("cross-DID endpoint err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
}

func TestCreateInboundRoute_DuplicateRejected(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})

	r := &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "shop",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	}
	if _, err := s.CreateInboundRoute(ctx, r); err != nil {
		t.Fatalf("first create: %v", err)
	}

	_, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "shop",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	})
	if !errors.Is(err, ErrRouteExists) {
		t.Errorf("exact duplicate: err = %v, want ErrRouteExists", err)
	}

	_, err = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "SHOP",
		MatchDomain:       "Example.COM",
		WebhookEndpointID: epID,
	})
	if !errors.Is(err, ErrRouteExists) {
		t.Errorf("case-variant duplicate: err = %v, want ErrRouteExists", err)
	}

	_, err = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "shop",
		MatchDomain:       "other.example",
		WebhookEndpointID: epID,
	})
	if err != nil {
		t.Errorf("same localpart, different domain: %v", err)
	}

	_, err = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID:          "did:plc:owner",
		MatchLocalpart:    "blog",
		MatchDomain:       "example.com",
		WebhookEndpointID: epID,
	})
	if err != nil {
		t.Errorf("different localpart, same domain: %v", err)
	}
}

func TestCreateInboundRoute_RestoresSameOwnerRevokedRow(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()
	owner := "did:plc:route-restore-owner"

	oldEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: owner,
		URL:      "https://old.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create old endpoint: %v", err)
	}
	newEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: owner,
		URL:      "https://new.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create new endpoint: %v", err)
	}
	created := &InboundRoute{
		OwnerDID: owner, MatchLocalpart: "Handle", MatchDomain: "Example.COM", WebhookEndpointID: oldEndpointID,
	}
	createdID, err := s.CreateInboundRoute(ctx, created)
	if err != nil {
		t.Fatalf("create route: %v", err)
	}
	if err := s.RevokeInboundRoute(ctx, createdID, owner); err != nil {
		t.Fatalf("revoke route: %v", err)
	}

	restored := &InboundRoute{
		OwnerDID: owner, MatchLocalpart: "HANDLE", MatchDomain: "example.com", WebhookEndpointID: newEndpointID,
	}
	restoredID, err := s.CreateInboundRoute(ctx, restored)
	if err != nil {
		t.Fatalf("restore through CreateInboundRoute: %v", err)
	}
	if restoredID != createdID || restored.ID != createdID {
		t.Fatalf("restore changed route id: created=%d restored=%d row=%+v", createdID, restoredID, restored)
	}
	if restored.OwnerDID != owner || restored.MatchLocalpart != "handle" || restored.MatchDomain != "example.com" || restored.WebhookEndpointID != newEndpointID || !restored.Enabled || restored.Revoked() {
		t.Fatalf("restored route = %+v", restored)
	}
	if restored.CreatedAt.Format(time.RFC3339) != created.CreatedAt.Format(time.RFC3339) {
		t.Fatalf("restore changed created_at: before=%v after=%v", created.CreatedAt, restored.CreatedAt)
	}

	rows, err := s.ListInboundRoutesByMember(ctx, owner)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("restore inserted a duplicate row: got %d routes", len(rows))
	}
	resolved, found, err := s.ResolveInboundRoute(ctx, "handle", "example.com")
	if err != nil || !found || resolved.ID != createdID || resolved.WebhookEndpointID != newEndpointID {
		t.Fatalf("resolve restored route: route=%+v found=%v err=%v", resolved, found, err)
	}
}

func TestCreateInboundRoute_RevokedCrossOwnerAndDisabledEndpointStayBlocked(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()
	owner := "did:plc:route-original"

	endpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: owner,
		URL:      "https://owner.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	created := &InboundRoute{
		OwnerDID: owner, MatchLocalpart: "reserved", MatchDomain: "example.com", WebhookEndpointID: endpointID,
	}
	createdID, err := s.CreateInboundRoute(ctx, created)
	if err != nil {
		t.Fatalf("create route: %v", err)
	}
	if err := s.RevokeInboundRoute(ctx, createdID, owner); err != nil {
		t.Fatalf("revoke route: %v", err)
	}

	foreignEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:route-other",
		URL:      "https://other.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create foreign endpoint: %v", err)
	}
	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:route-other", MatchLocalpart: "RESERVED", MatchDomain: "Example.COM", WebhookEndpointID: foreignEndpointID,
	}); !errors.Is(err, ErrRouteExists) {
		t.Fatalf("cross-owner restore err = %v, want ErrRouteExists", err)
	}

	if err := s.DisableInboundWebhookEndpoint(ctx, endpointID, owner); err != nil {
		t.Fatalf("disable endpoint: %v", err)
	}
	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: owner, MatchLocalpart: "reserved", MatchDomain: "example.com", WebhookEndpointID: endpointID,
	}); !errors.Is(err, ErrInboundWebhookEndpointNotFound) {
		t.Fatalf("disabled endpoint restore err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}

	got, err := s.GetInboundRoute(ctx, createdID, owner)
	if err != nil {
		t.Fatalf("get route: %v", err)
	}
	if got.Enabled || !got.Revoked() || got.WebhookEndpointID != endpointID {
		t.Fatalf("blocked restore changed tombstone: %+v", got)
	}
}

func TestListInboundRoutesByMember_OwnerScoped(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epA, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	epB, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:b",
		URL:      "https://b.example.com/wh",
	})

	_, _ = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:a", MatchLocalpart: "shop", MatchDomain: "a.example", WebhookEndpointID: epA,
	})
	_, _ = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:a", MatchLocalpart: "blog", MatchDomain: "a.example", WebhookEndpointID: epA,
	})
	_, _ = s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:b", MatchLocalpart: "shop", MatchDomain: "b.example", WebhookEndpointID: epB,
	})

	a, err := s.ListInboundRoutesByMember(ctx, "did:plc:a")
	if err != nil {
		t.Fatalf("List a: %v", err)
	}
	if len(a) != 2 {
		t.Errorf("owner a: got %d routes, want 2", len(a))
	}
	b, err := s.ListInboundRoutesByMember(ctx, "did:plc:b")
	if err != nil {
		t.Fatalf("List b: %v", err)
	}
	if len(b) != 1 {
		t.Errorf("owner b: got %d routes, want 1", len(b))
	}
}

func TestGetInboundRoute_OwnerScoped(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	id, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:a", MatchLocalpart: "shop", MatchDomain: "a.example", WebhookEndpointID: epID,
	})
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	r, err := s.GetInboundRoute(ctx, id, "did:plc:a")
	if err != nil {
		t.Fatalf("Get same DID: %v", err)
	}
	if r.ID != id || r.MatchLocalpart != "shop" || r.MatchDomain != "a.example" {
		t.Errorf("route mismatch: %+v", r)
	}
	if r.WebhookEndpointID != epID {
		t.Errorf("endpoint id = %d, want %d", r.WebhookEndpointID, epID)
	}

	_, err = s.GetInboundRoute(ctx, id, "did:plc:b")
	if err != ErrRouteNotFound {
		t.Errorf("cross-DID err = %v, want ErrRouteNotFound", err)
	}

	_, err = s.GetInboundRoute(ctx, 99999, "did:plc:a")
	if err != ErrRouteNotFound {
		t.Errorf("nonexistent err = %v, want ErrRouteNotFound", err)
	}
}

func TestUpdateInboundRouteEndpoint_PreservesRouteIdentityAndOwnerScope(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	owner := "did:plc:route-update-owner"
	oldEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: owner,
		URL:      "https://old.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create old endpoint: %v", err)
	}
	newEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: owner,
		URL:      "https://new.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create new endpoint: %v", err)
	}
	foreignEndpointID, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:route-update-other",
		URL:      "https://foreign.example.com/inbound",
	})
	if err != nil {
		t.Fatalf("create foreign endpoint: %v", err)
	}
	routeID, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: owner, MatchLocalpart: "orders", MatchDomain: "example.com", WebhookEndpointID: oldEndpointID,
	})
	if err != nil {
		t.Fatalf("create route: %v", err)
	}
	before, err := s.GetInboundRoute(ctx, routeID, owner)
	if err != nil {
		t.Fatalf("get route before update: %v", err)
	}

	updated, err := s.UpdateInboundRouteEndpoint(ctx, routeID, owner, newEndpointID)
	if err != nil {
		t.Fatalf("update route: %v", err)
	}
	if updated.ID != before.ID || updated.OwnerDID != before.OwnerDID ||
		updated.MatchLocalpart != before.MatchLocalpart || updated.MatchDomain != before.MatchDomain ||
		!updated.CreatedAt.Equal(before.CreatedAt) {
		t.Fatalf("update changed route identity: before=%+v after=%+v", before, updated)
	}
	if updated.WebhookEndpointID != newEndpointID || !updated.Enabled || updated.Revoked() {
		t.Fatalf("updated route = %+v, want active endpoint %d", updated, newEndpointID)
	}
	resolved, ok, err := s.ResolveInboundRoute(ctx, "orders", "example.com")
	if err != nil || !ok || resolved.WebhookEndpointID != newEndpointID {
		t.Fatalf("resolved route = %+v, ok=%v err=%v; want endpoint %d", resolved, ok, err, newEndpointID)
	}

	if _, err := s.UpdateInboundRouteEndpoint(ctx, routeID, owner, foreignEndpointID); err != ErrInboundWebhookEndpointNotFound {
		t.Fatalf("foreign endpoint update err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
	if err := s.DisableInboundWebhookEndpoint(ctx, oldEndpointID, owner); err != nil {
		t.Fatalf("disable old endpoint: %v", err)
	}
	if _, err := s.UpdateInboundRouteEndpoint(ctx, routeID, owner, oldEndpointID); err != ErrInboundWebhookEndpointNotFound {
		t.Fatalf("disabled endpoint update err = %v, want ErrInboundWebhookEndpointNotFound", err)
	}
	unchanged, err := s.GetInboundRoute(ctx, routeID, owner)
	if err != nil || unchanged.WebhookEndpointID != newEndpointID {
		t.Fatalf("foreign endpoint attempt mutated route: route=%+v err=%v", unchanged, err)
	}
	if _, err := s.UpdateInboundRouteEndpoint(ctx, routeID, "did:plc:route-update-other", foreignEndpointID); err != ErrRouteNotFound {
		t.Fatalf("cross-owner route update err = %v, want ErrRouteNotFound", err)
	}
	if err := s.RevokeInboundRoute(ctx, routeID, owner); err != nil {
		t.Fatalf("revoke route: %v", err)
	}
	if _, err := s.UpdateInboundRouteEndpoint(ctx, routeID, owner, newEndpointID); err != ErrRouteNotFound {
		t.Fatalf("revoked route update err = %v, want ErrRouteNotFound", err)
	}
}

func TestRevokeInboundRoute_OwnerScoped(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:a",
		URL:      "https://a.example.com/wh",
	})
	id, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:a", MatchLocalpart: "shop", MatchDomain: "a.example", WebhookEndpointID: epID,
	})
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	if err := s.RevokeInboundRoute(ctx, id, "did:plc:b"); err != ErrRouteNotFound {
		t.Errorf("cross-DID revoke err = %v, want ErrRouteNotFound", err)
	}

	if err := s.RevokeInboundRoute(ctx, id, "did:plc:a"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	r, err := s.GetInboundRoute(ctx, id, "did:plc:a")
	if err != nil {
		t.Fatalf("Get after revoke: %v", err)
	}
	if !r.Revoked() {
		t.Error("route must be revoked")
	}
	if r.Enabled {
		t.Error("route must be disabled (enabled=false)")
	}

	if err := s.RevokeInboundRoute(ctx, id, "did:plc:a"); err != ErrRouteNotFound {
		t.Errorf("re-revoke err = %v, want ErrRouteNotFound", err)
	}
}

func TestResolveInboundRoute_ExactHit(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	r := &InboundRoute{
		OwnerDID: "did:plc:owner", MatchLocalpart: "shop", MatchDomain: "example.com", WebhookEndpointID: epID,
	}
	if _, err := s.CreateInboundRoute(ctx, r); err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	got, found, err := s.ResolveInboundRoute(ctx, "shop", "example.com")
	if err != nil {
		t.Fatalf("ResolveInboundRoute: %v", err)
	}
	if !found {
		t.Fatal("expected a hit")
	}
	if got.ID != r.ID {
		t.Errorf("resolved id = %d, want %d", got.ID, r.ID)
	}
	if got.WebhookEndpointID != epID {
		t.Errorf("resolved endpoint = %d, want %d", got.WebhookEndpointID, epID)
	}

	got, found, _ = s.ResolveInboundRoute(ctx, "SHOP", "EXAMPLE.COM")
	if !found || got.ID != r.ID {
		t.Errorf("case-insensitive resolve: found=%v id=%d", found, got.ID)
	}
}

func TestResolveInboundRoute_CatchAllFallback(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	r := &InboundRoute{
		OwnerDID: "did:plc:owner", MatchDomain: "example.com", WebhookEndpointID: epID,
	}
	if _, err := s.CreateInboundRoute(ctx, r); err != nil {
		t.Fatalf("CreateInboundRoute catch-all: %v", err)
	}

	for _, lp := range []string{"anything", "replies+abc123", "discourse-notify-xyz", "x"} {
		got, found, err := s.ResolveInboundRoute(ctx, lp, "example.com")
		if err != nil {
			t.Fatalf("ResolveInboundRoute %s: %v", lp, err)
		}
		if !found {
			t.Errorf("catch-all must route %s@example.com: found=false", lp)
		}
		if got.ID != r.ID {
			t.Errorf("catch-all id mismatch for %s: got %d, want %d", lp, got.ID, r.ID)
		}
	}
}

func TestResolveInboundRoute_ExactBeatsCatchAll(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	exact, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:owner", MatchLocalpart: "shop", MatchDomain: "example.com", WebhookEndpointID: epID,
	})
	if err != nil {
		t.Fatalf("create exact: %v", err)
	}
	catch, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:owner", MatchDomain: "catch.example", WebhookEndpointID: epID,
	})
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}
	_ = catch

	got, found, err := s.ResolveInboundRoute(ctx, "shop", "example.com")
	if err != nil {
		t.Fatalf("ResolveInboundRoute: %v", err)
	}
	if !found {
		t.Fatal("expected a hit")
	}
	if got.ID != exact {
		t.Errorf("exact match must win: got id=%d, want exact id=%d", got.ID, exact)
	}
}

func TestResolveInboundRoute_RevokedFailsClosed(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	id, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:owner", MatchLocalpart: "shop", MatchDomain: "example.com", WebhookEndpointID: epID,
	})
	if err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}
	if err := s.RevokeInboundRoute(ctx, id, "did:plc:owner"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	got, found, err := s.ResolveInboundRoute(ctx, "shop", "example.com")
	if err != nil {
		t.Fatalf("revoked route: %v", err)
	}
	if found {
		t.Error("revoked route must not resolve")
	}
	if got != (InboundRoute{}) {
		t.Errorf("revoked route must return zero InboundRoute, got %+v", got)
	}
}

func TestResolveInboundRoute_UnknownMissByteIdentical(t *testing.T) {
	s := inboundTestStore(t)

	got, found, err := s.ResolveInboundRoute(context.Background(), "ghost", "nowhere.example")
	if err != nil {
		t.Fatalf("ResolveInboundRoute: %v", err)
	}
	if found {
		t.Error("missing route resolved found=true")
	}
	if got != (InboundRoute{}) {
		t.Errorf("missing route must return zero InboundRoute, got %+v", got)
	}
}

func TestResolveInboundRoute_CatchAllOnDifferentDomainDoesNotLeak(t *testing.T) {
	s := inboundTestStore(t)
	ctx := context.Background()

	epID, _, _ := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: "did:plc:owner",
		URL:      "https://example.com/webhook",
	})
	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{
		OwnerDID: "did:plc:owner", MatchDomain: "example.com", WebhookEndpointID: epID,
	}); err != nil {
		t.Fatalf("CreateInboundRoute: %v", err)
	}

	got, found, err := s.ResolveInboundRoute(ctx, "anything", "other.example")
	if err != nil {
		t.Fatalf("ResolveInboundRoute: %v", err)
	}
	if found {
		t.Error("catch-all on example.com must not route other.example")
	}
	if got != (InboundRoute{}) {
		t.Errorf("cross-domain miss must return zero InboundRoute, got %+v", got)
	}
}
