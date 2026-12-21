// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

const testWarmupDomain = "secondary.example.test"

type testWarmupRuntime struct{ OperatorRuntime }

func (*testWarmupRuntime) ListMemberWarmupDomains(context.Context, string) ([]string, error) {
	return []string{testWarmupDomain}, nil
}

func (*testWarmupRuntime) SendWarmupForDomain(_ context.Context, _, domain string) (*relay.WarmupResult, error) {
	if domain != testWarmupDomain {
		return nil, ErrInvalid
	}
	return &relay.WarmupResult{Sent: 1}, nil
}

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
	RegisterOperatorRuntime(server, &testWarmupRuntime{}, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorClient(wire)
	runtime := NewOperatorRuntimeClient(wire)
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
	if err := wire.RequireMethods(ctx, "ListMemberWarmupDomains", "SendWarmupForDomain"); err != nil {
		t.Fatalf("warmup domain capabilities: %v", err)
	}
	domains, err := runtime.ListMemberWarmupDomains(ctx, did)
	if err != nil || !slices.Equal(domains, []string{testWarmupDomain}) {
		t.Fatalf("viewer list warmup domains = %v, %v", domains, err)
	}
	if _, err := runtime.SendWarmupForDomain(ctx, did, testWarmupDomain); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer warmup send: %v", err)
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
	if result, err := runtime.SendWarmupForDomain(ctx, did, testWarmupDomain); err != nil || result == nil || result.Sent != 1 {
		t.Fatalf("operator warmup send = %+v, %v", result, err)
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

type testInboxPauseRuntime struct {
	OperatorRuntime
	actions chan string
}

func (p *testInboxPauseRuntime) GetInboxSendingPause(context.Context, string) (relaystore.InboxSendingPause, error) {
	return relaystore.InboxSendingPause{}, nil
}

func (p *testInboxPauseRuntime) SetInboxSendingPause(_ context.Context, _ string, paused bool, _ string, actor string) (relaystore.InboxSendingPause, error) {
	p.actions <- actor
	return relaystore.InboxSendingPause{Paused: paused}, nil
}

func TestInboxSendingPauseRequiresAnAdminAndUsesTheirVerifiedIdentity(t *testing.T) {
	store := relaystoretest.New(t)
	secret := []byte("operator-session-test-secret-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer("operator", testToken, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	runtime := &testInboxPauseRuntime{actions: make(chan string, 1)}
	RegisterOperatorRuntime(server, runtime, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorRuntimeClient(wire)
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	ticket, err := issuer.Issue(did, "", "", "operator-browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOperatorSession(t.Context(), ticket, "operator-browser")
	if _, err := client.GetInboxSendingPause(t.Context(), ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("read without ticket: %v", err)
	}
	for _, role := range []string{"viewer", "operator", "admin"} {
		if err := relaystoretest.GrantOperatorRole(ctx, store, did, role, "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := client.GetInboxSendingPause(ctx, ""); err != nil {
			t.Fatalf("%s read: %v", role, err)
		}
		got, err := client.SetInboxSendingPause(ctx, "", true, "synthetic hold", "forged-actor")
		if role != "admin" {
			if !errors.Is(err, ErrForbidden) || len(runtime.actions) != 0 {
				t.Fatalf("%s write: state=%+v err=%v", role, got, err)
			}
			continue
		}
		if err != nil || !got.Paused || len(runtime.actions) != 1 {
			t.Fatalf("admin write: state=%+v err=%v", got, err)
		}
		if actor := <-runtime.actions; actor != did {
			t.Fatalf("admin actor=%q, want verified DID", actor)
		}
	}
}
