// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type fakeOperatorRoleStore struct {
	role string
	err  error
}

func (f fakeOperatorRoleStore) OperatorRole(_ context.Context, _ string) (string, error) {
	return f.role, f.err
}

func newTestSessionIssuer(t *testing.T) (*sessions.Issuer, *sessions.Verifier) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := sessions.NewEd25519Issuer(private, sessions.OperatorTicketTTL)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewEd25519Verifier(public)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, verifier
}

func TestRelayOperatorIssuerMintsUABoundTicket(t *testing.T) {
	issuer, verifier := newTestSessionIssuer(t)
	subject := newRelayOperatorIssuer(issuer, fakeOperatorRoleStore{role: "operator"}, "https://relay.internal.example")
	url := subject.IssueOperatorTicketWithUA(context.Background(), "did:plc:op", "UA/1")
	if !strings.HasPrefix(url, "https://relay.internal.example/ui/auth/handoff?ticket=") {
		t.Fatalf("handoff URL = %q", url)
	}
	ticket := strings.TrimPrefix(url, "https://relay.internal.example/ui/auth/handoff?ticket=")
	v, err := verifier.Verify(ticket, "UA/1", sessions.FlowOperator)
	if err != nil {
		t.Fatalf("verify ticket: %v", err)
	}
	if v.DID != "did:plc:op" {
		t.Fatalf("DID = %q", v.DID)
	}
	if _, err := verifier.Verify(ticket, "other-UA", sessions.FlowOperator); err == nil {
		t.Fatal("ticket verifies under a different User-Agent")
	}
}

func TestRelayOperatorIssuerFailClosed(t *testing.T) {
	did := "did:plc:op"
	cases := []struct {
		name    string
		subject func() *relayOperatorIssuer
	}{
		{"nil issuer", func() *relayOperatorIssuer {
			return newRelayOperatorIssuer(nil, fakeOperatorRoleStore{role: "operator"}, "https://relay.internal.example")
		}},
		{"nil role source", func() *relayOperatorIssuer {
			return newRelayOperatorIssuer(newTestSessionIssuer2(t), nil, "https://relay.internal.example")
		}},
		{"unset base URL", func() *relayOperatorIssuer {
			return newRelayOperatorIssuer(newTestSessionIssuer2(t), fakeOperatorRoleStore{role: "operator"}, " ")
		}},
		{"non-operator role", func() *relayOperatorIssuer {
			return newRelayOperatorIssuer(newTestSessionIssuer2(t), fakeOperatorRoleStore{role: ""}, "https://relay.internal.example")
		}},
		{"role lookup error", func() *relayOperatorIssuer {
			return newRelayOperatorIssuer(newTestSessionIssuer2(t), fakeOperatorRoleStore{err: context.DeadlineExceeded}, "https://relay.internal.example")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.subject().IssueOperatorTicketWithUA(context.Background(), did, "UA/1"); got != "" {
				t.Fatalf("issued %q, want fail-closed empty", got)
			}
		})
	}
}

func newTestSessionIssuer2(t *testing.T) *sessions.Issuer {
	issuer, _ := newTestSessionIssuer(t)
	return issuer
}

func TestRelayOperatorIssuerNormalizesBaseURL(t *testing.T) {
	issuer, _ := newTestSessionIssuer(t)
	for _, base := range []string{
		"https://admin.example", "https://admin.example/", "https://admin.example/ ",
		"\t https://admin.example/// \n", "https://admin.example/portal/ \t",
	} {
		t.Run(base, func(t *testing.T) {
			subject := newRelayOperatorIssuer(issuer, fakeOperatorRoleStore{role: "operator"}, base)
			prefix := "https://admin.example"
			if strings.Contains(base, "/portal") {
				prefix += "/portal"
			}
			got := subject.IssueOperatorTicketWithUA(t.Context(), "did:plc:op", "UA/1")
			if !strings.HasPrefix(got, prefix+"/ui/auth/handoff?ticket=") {
				t.Fatalf("handoff URL = %q", got)
			}
		})
	}
}

func TestRelayOperatorIssuerTicketTTLMatchesContract(t *testing.T) {
	issuer, verifier := newTestSessionIssuer(t)
	subject := newRelayOperatorIssuer(issuer, fakeOperatorRoleStore{role: "operator"}, "https://relay.internal.example")
	url := subject.IssueOperatorTicketWithUA(context.Background(), "did:plc:op", "UA/1")
	ticket := strings.TrimPrefix(url, "https://relay.internal.example/ui/auth/handoff?ticket=")
	v, err := verifier.Verify(ticket, "UA/1", sessions.FlowOperator)
	if err != nil {
		t.Fatalf("verify ticket: %v", err)
	}
	remaining := time.Until(v.ExpiresAt)
	if remaining > sessions.OperatorTicketTTL || remaining < sessions.OperatorTicketTTL-time.Minute {
		t.Fatalf("ticket lifetime = %v, want %v", remaining, sessions.OperatorTicketTTL)
	}
}
