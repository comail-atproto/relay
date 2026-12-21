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

type domainUnpauseProbe struct {
	OperatorRuntime
	actor string
}

func (p *domainUnpauseProbe) UnpauseSendingDomain(_ context.Context, _, _ string, _ time.Time, _, _, actor string) error {
	p.actor = actor
	return nil
}

func TestUnpauseSendingDomainRequiresLiveOperatorAndBindsActor(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("operator-domain-session-0123456789012345")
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
	probe := &domainUnpauseProbe{}
	RegisterOperatorRuntime(server, probe, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorRuntimeClient(wire)
	const actor = "did:plc:unpauseoperator"
	ticket, err := issuer.Issue(actor, "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOperatorSession(t.Context(), ticket, "browser")
	call := func(ctx context.Context) error {
		return client.UnpauseSendingDomain(ctx, "did:plc:member", "paused.example", time.Now(), "bounces", "reviewed", "forged")
	}
	if err := call(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("service credential authorized unpause: %v", err)
	}
	if err := relaystoretest.GrantOperatorRole(t.Context(), store, actor, "viewer", "test"); err != nil {
		t.Fatal(err)
	}
	if err := call(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer authorized unpause: %v", err)
	}
	if err := relaystoretest.GrantOperatorRole(t.Context(), store, actor, "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if err := call(ctx); err != nil || probe.actor != actor {
		t.Fatalf("unpause actor = %q, error = %v", probe.actor, err)
	}
	if err := relaystoretest.RevokeOperatorRole(t.Context(), store, actor, "test"); err != nil {
		t.Fatal(err)
	}
	if err := call(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked operator authorized unpause: %v", err)
	}
}
