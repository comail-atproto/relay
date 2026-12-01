// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type privateOperatorStore struct{ OperatorStore }

func (*privateOperatorStore) OperatorRole(context.Context, string) (string, error) {
	return "viewer", nil
}

func (*privateOperatorStore) ListWebhookEndpoints(context.Context, string) ([]*relaystore.WebhookEndpoint, error) {
	return []*relaystore.WebhookEndpoint{{ID: 7, URL: "https://example.test/hook", Secret: "private-signing-key"}}, nil
}

func TestOperatorReadsDoNotExportSigningMaterial(t *testing.T) {
	server, _ := NewServer("operator", testToken, StoreErrors())
	store := &privateOperatorStore{}
	RegisterOperatorStore(server, store, nil)
	secret := []byte("operator-redaction-test-secret-0123456789")
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue("did:plc:viewer", "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithOperatorSession(context.Background(), ticket, "browser")
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	client := NewOperatorClient(wire)
	hooks, err := client.ListWebhookEndpoints(ctx, "did:plc:member")
	if err != nil || len(hooks) != 1 || hooks[0].Secret != "" || hooks[0].URL != "https://example.test/hook" {
		t.Fatalf("webhook read=%+v err=%v", hooks, err)
	}
}
