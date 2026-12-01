// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestOperatorAuthorityRechecksRoleAndBindsAuditActor(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("operator-session-test-secret-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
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
	client := NewOperatorClient(wire)
	const did = "did:plc:operator"
	if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, "viewer", "test"); err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue(did, "", "", "operator-browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOperatorSession(context.Background(), ticket, "operator-browser")
	if _, err := client.Stats(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("credential alone granted UI data: %v", err)
	}
	if _, err := client.Stats(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.InsertWarmupSeed(ctx, "seed@example.test"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer mutation: %v", err)
	}
	if err := relaystoretest.GrantOperatorRole(context.Background(), store, did, "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if err := client.InsertWarmupSeed(ctx, "seed@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseProviderDeliveryHold(ctx, 1, "forged", "test"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator destructive action: %v", err)
	}
	if err := client.RecordOperatorAction(ctx, "forged-actor", "bearer", "test.action", "target", "test"); err != nil {
		t.Fatal(err)
	}
	rows, _, err := store.ListOperatorActionsPage(context.Background(), relaystore.OperatorActionFilter{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Actor != did || rows[0].ActorSource != "atproto" {
		t.Fatalf("audit attribution=%+v %v", rows, err)
	}
	if err := relaystoretest.RevokeOperatorRole(context.Background(), store, did, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Stats(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked role still works: %v", err)
	}
}

func TestRelayOperatorRetainsOrdinaryAuthority(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("independent-operator-key-000000000000")
	issuer, _ := sessions.NewIssuer(secret, time.Hour)
	verifier, _ := sessions.NewVerifier(secret)
	server, _ := NewServer("operator", testToken, StoreErrors())
	RegisterOperatorStore(server, store, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.GrantOperatorRole(context.Background(), store, "did:plc:operator", "admin", "test"); err != nil {
		t.Fatal(err)
	}
	ticket, _ := issuer.Issue("did:plc:operator", "", "", "browser", sessions.FlowOperator)
	ctx := WithOperatorSession(context.Background(), ticket, "browser")
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorClient(wire)
	if err := client.CheckCompatibility(ctx); err != nil {
		t.Fatal("Relay-only Operator readiness:", err)
	}
	if _, err := client.Stats(ctx); err != nil {
		t.Fatal("ordinary Relay authority unavailable:", err)
	}
}
