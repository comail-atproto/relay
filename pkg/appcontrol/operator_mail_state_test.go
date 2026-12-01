// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestGetMemberMailState(t *testing.T) {
	store := relaystoretest.New(t)
	ctx := t.Context()
	const did, other, unknown, viewer = "did:plc:member", "did:plc:other", "did:plc:unknown", "did:plc:viewer"
	accounts, mail := relaystoretest.Accounts(store), store.SQLDB()
	for _, member := range []relaystore.Member{
		{DID: did, SendCount: 17, WarmingOverride: "warmed", ContactEmail: "member@example.test"},
		{DID: other},
	} {
		member.Status = relaystore.StatusActive
		if err := relaystoretest.InsertMember(ctx, store, &member); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := accounts.ExecContext(ctx, `
		INSERT INTO member_domains (domain, did, ownership_id, created_at, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector)
		VALUES ('current.example', ?, 'current', '', x'01', x'', x'', 'test'),
		       ('reclaimed.example', ?, 'new', '', x'01', x'', x'', 'test'),
		       ('wrong-did.example', ?, 'same-id', '', x'01', x'', x'', 'test'),
		       ('missing.example', ?, 'missing', '', x'01', x'', x'', 'test'),
		       ('foreign.example', ?, 'foreign', '', x'01', x'', x'', 'test')`, did, did, did, did, other); err != nil {
		t.Fatal(err)
	}
	if _, err := mail.ExecContext(ctx, `
		INSERT INTO domain_mail_state (domain, member_did, ownership_id, dkim_rsa_privkey, dkim_ed_privkey,
		                              api_key_last_used_at, warming_phase, warm_start_at, warming_override)
		VALUES ('current.example', :did, 'current', x'02', x'03', '2026-11-20T12:00:00Z', 'warm', '2026-11-19T12:00:00Z', 'ramping'),
		       ('reclaimed.example', :did, 'old', x'02', x'03', '', 'warm', '', 'warmed'),
		       ('wrong-did.example', :other, 'same-id', x'02', x'03', '', 'warm', '', 'warmed'),
		       ('foreign.example', :did, 'foreign', x'02', x'03', '', 'warm', '', 'warmed');
		INSERT INTO member_mail_state (member_did, warming_override) VALUES (:unknown, 'warmed')`,
		sql.Named("did", did), sql.Named("other", other), sql.Named("unknown", unknown)); err != nil {
		t.Fatal(err)
	}

	if err := relaystoretest.GrantOperatorRole(ctx, store, viewer, "viewer", "test"); err != nil {
		t.Fatal(err)
	}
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
	RegisterOperatorStore(server, store, nil)
	if err := server.RequireOperatorSessions(verifier, store); err != nil {
		t.Fatal(err)
	}
	wire, err := NewClient(serveUnix(t, server), "operator", testToken, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	ticket, err := issuer.Issue(viewer, "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	viewerCtx := WithOperatorSession(ctx, ticket, "browser")
	call := func(ctx context.Context, did string) (json.RawMessage, error) {
		var got json.RawMessage
		err := wire.Call(ctx, "GetMemberMailState", struct {
			Arguments []string `json:"arguments"`
		}{[]string{did}}, &got)
		return got, err
	}
	t.Run("viewer sees only current mail fields", func(t *testing.T) {
		want := `{"values":[{"SendCount":17,"WarmingOverride":"warmed","Domains":{
			"current.example":{"LastUsedAt":"2026-11-20T12:00:00Z","WarmingPhase":"warm","WarmStartAt":"2026-11-19T12:00:00Z","WarmingOverride":"ramping"},
			"missing.example":{"LastUsedAt":"0001-01-01T00:00:00Z","WarmingPhase":"","WarmStartAt":"0001-01-01T00:00:00Z","WarmingOverride":""},
			"reclaimed.example":{"LastUsedAt":"0001-01-01T00:00:00Z","WarmingPhase":"","WarmStartAt":"0001-01-01T00:00:00Z","WarmingOverride":""},
			"wrong-did.example":{"LastUsedAt":"0001-01-01T00:00:00Z","WarmingPhase":"","WarmStartAt":"0001-01-01T00:00:00Z","WarmingOverride":""}
		}}]}`
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(want)); err != nil {
			t.Fatal(err)
		}
		got, err := call(viewerCtx, did)
		if err != nil || !bytes.Equal(got, compact.Bytes()) {
			t.Fatalf("mail state = %s, %v\nwant %s", got, err, compact.Bytes())
		}
	})
	t.Run("known member with no mail state", func(t *testing.T) {
		const want = `{"values":[{"SendCount":0,"WarmingOverride":"","Domains":{"foreign.example":{"LastUsedAt":"0001-01-01T00:00:00Z","WarmingPhase":"","WarmStartAt":"0001-01-01T00:00:00Z","WarmingOverride":""}}}]}`
		if got, err := call(viewerCtx, other); err != nil || string(got) != want {
			t.Fatalf("mail state = %s, %v\nwant %s", got, err, want)
		}
	})
	t.Run("unknown member", func(t *testing.T) {
		if _, err := call(viewerCtx, unknown); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("unknown member: %v, want not found", err)
		}
	})
	t.Run("no ticket", func(t *testing.T) {
		if _, err := call(ctx, did); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("no ticket: %v, want unauthorized", err)
		}
	})
	for _, tc := range []struct {
		name  string
		db    *sql.DB
		table string
	}{
		{"Relay read fails", mail, "domain_mail_state"},
		{"Accounts read fails", accounts, "member_domains"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.db.ExecContext(ctx, "ALTER TABLE "+tc.table+" RENAME TO unavailable"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := tc.db.Exec("ALTER TABLE unavailable RENAME TO " + tc.table); err != nil {
					t.Error(err)
				}
			})
			if _, err := call(viewerCtx, did); !errors.Is(err, ErrInternal) {
				t.Fatalf("read failure: %v, want internal error", err)
			}
		})
	}
	t.Run("invalid mail timestamp", func(t *testing.T) {
		if _, err := mail.ExecContext(ctx, "UPDATE domain_mail_state SET warm_start_at = 'invalid' WHERE domain = 'current.example'"); err != nil {
			t.Fatal(err)
		}
		if _, err := call(viewerCtx, did); !errors.Is(err, ErrInternal) {
			t.Fatalf("invalid mail timestamp: %v, want internal error", err)
		}
	})
}
