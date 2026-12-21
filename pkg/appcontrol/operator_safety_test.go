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

type safetyRuntimeProbe struct {
	OperatorRuntime
	actor                string
	reviews, assignments int
}

func (p *safetyRuntimeProbe) ReviewSentinelAlert(ctx context.Context, did string, id int64, reason, actor string) (relaystore.SentinelReviewResult, error) {
	p.actor = actor
	p.reviews++
	return relaystore.SentinelReviewResult{AlertID: id, Changed: true}, nil
}
func (p *safetyRuntimeProbe) AssignSupportTier(ctx context.Context, did, tier, reason, actor string) error {
	p.actor = actor
	p.assignments++
	return nil
}

func TestOperatorSafetyAuthorityBindsActorAndRechecksRole(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secret := []byte("operator-safety-session-0123456789012345")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	server, _ := NewServer("operator", testToken, StoreErrors())
	probe := &safetyRuntimeProbe{}
	RegisterOperatorRuntime(server, probe, nil)
	if err = server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorRuntimeClient(wire)
	const did = "did:plc:operator"
	ticket, err := issuer.Issue(did, "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOperatorSession(t.Context(), ticket, "browser")
	if _, err = client.ReviewSentinelAlert(t.Context(), "target", 1, "reviewed", "forged"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("service credential authorized review: %v", err)
	}
	if err = relaystoretest.GrantOperatorRole(t.Context(), store, did, "viewer", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.ReviewSentinelAlert(ctx, "target", 1, "reviewed", "forged"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer review=%v", err)
	}
	if err = relaystoretest.GrantOperatorRole(t.Context(), store, did, "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.ReviewSentinelAlert(ctx, "target", 1, "reviewed", "forged"); err != nil {
		t.Fatal(err)
	}
	if probe.reviews != 1 || probe.actor != did {
		t.Fatalf("spoofed actor: %+v", probe)
	}
	if err = client.AssignSupportTier(ctx, "target", "community", "reviewed", "forged"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("moderator support assignment=%v", err)
	}
	if err = relaystoretest.GrantOperatorRole(t.Context(), store, did, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if err = client.AssignSupportTier(ctx, "target", "community", "reviewed", "forged"); err != nil {
		t.Fatal(err)
	}
	if probe.assignments != 1 || probe.actor != did {
		t.Fatalf("spoofed support actor: %+v", probe)
	}
	if err = relaystoretest.RevokeOperatorRole(t.Context(), store, did, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.ReviewSentinelAlert(ctx, "target", 1, "reviewed", did); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked role review=%v", err)
	}
}
