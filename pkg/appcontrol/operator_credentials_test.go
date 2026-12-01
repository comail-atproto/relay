// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type operatorRoleFixture struct {
	role string
	err  error
}

func (r operatorRoleFixture) OperatorRole(context.Context, string) (string, error) {
	return r.role, r.err
}

func TestOperatorAuthorityRejectsUntrustedSessionsBeforeMutation(t *testing.T) {
	secret := []byte("operator-authorization-matrix-0123456789")
	issuer, err := sessions.NewIssuer(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier(secret)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue("did:plc:operator", "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ticket, agent, role string
		roleErr                   error
		want                      int
	}{
		{name: "no ticket", agent: "browser", role: "admin", want: http.StatusUnauthorized},
		{name: "forged ticket", ticket: "forged", agent: "browser", role: "admin", want: http.StatusUnauthorized},
		{name: "wrong browser", ticket: ticket, agent: "attacker", role: "admin", want: http.StatusUnauthorized},
		{name: "role lookup fails", ticket: ticket, agent: "browser", role: "admin", roleErr: errors.New("private lookup failure"), want: http.StatusUnauthorized},
		{name: "revoked role", ticket: ticket, agent: "browser", want: http.StatusForbidden},
		{name: "unknown role", ticket: ticket, agent: "browser", role: "superuser", want: http.StatusForbidden},
		{name: "viewer", ticket: ticket, agent: "browser", role: "viewer", want: http.StatusForbidden},
		{name: "operator cannot destroy", ticket: ticket, agent: "browser", role: "operator", want: http.StatusForbidden},
		{name: "admin", ticket: ticket, agent: "browser", role: "admin", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, err := NewServer("operator", testToken, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := server.RequireOperatorSessions(verifier, operatorRoleFixture{tc.role, tc.roleErr}); err != nil {
				t.Fatal(err)
			}
			calls := 0
			Register(server, "DeleteAccount", func(context.Context, struct{}) (struct{}, error) { calls++; return struct{}{}, nil })
			req := httptest.NewRequest(http.MethodPost, "/v1/operator/DeleteAccount", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Comail-Operator-Ticket", tc.ticket)
			req.Header.Set("X-Comail-Operator-User-Agent", tc.agent)
			w := httptest.NewRecorder()
			server.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d", w.Code, tc.want)
			}
			wantCalls := 0
			if tc.want == http.StatusOK {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("mutation calls=%d want=%d", calls, wantCalls)
			}
			if strings.Contains(w.Body.String(), "private lookup") {
				t.Fatal("response exposed lookup details")
			}
		})
	}
}
