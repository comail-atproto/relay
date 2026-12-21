// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"testing"
	"time"
)

func TestAuditedDomainUnpauseChecksOwnerAndPause(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:unpauseowner"
	const domain = "audit.example"
	const actor = "did:plc:operator"
	insertTestMemberWithDomain(t, s, did, domain)
	if err := s.PauseDomain(ctx, domain, "bounce threshold"); err != nil {
		t.Fatal(err)
	}
	pausedAt, _, _, err := s.GetDomainPauseInfo(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		did string
		at  time.Time
	}{
		{"did:plc:other", pausedAt},
		{did, pausedAt.Add(-time.Minute)},
	} {
		if err := s.UnpauseDomainAudited(ctx, tc.did, domain, tc.at, "bounce threshold", actor, "cause fixed"); !errors.Is(err, ErrDomainPauseChanged) {
			t.Fatalf("unpause %v = %v, want conflict", tc, err)
		}
	}
	if _, _, paused, err := s.GetDomainPauseInfo(ctx, domain); err != nil || !paused {
		t.Fatalf("rejected requests changed the pause: %v, %v", paused, err)
	}
	if err := s.UnpauseDomainAudited(ctx, did, domain, pausedAt, "bounce threshold", actor, "cause fixed"); err != nil {
		t.Fatal(err)
	}
	if _, _, paused, err := s.GetDomainPauseInfo(ctx, domain); err != nil || paused {
		t.Fatalf("successful request did not clear the pause: %v, %v", paused, err)
	}
	if err := s.UnpauseDomainAudited(ctx, did, domain, pausedAt, "bounce threshold", actor, "cause fixed"); !errors.Is(err, ErrDomainPauseChanged) {
		t.Fatalf("repeat = %v, want conflict", err)
	}
	rows, err := s.ListOperatorActions(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("audit = %+v, %v", rows, err)
	}
	a := rows[0]
	if a.Actor != actor || a.ActorSource != "atproto" || a.Action != "domain.unpause" || a.Target != domain || a.Detail != "cause fixed" || a.CreatedAt == "" {
		t.Fatalf("audit = %+v", a)
	}
}

func TestAuditedDomainUnpauseRollsBackWhenAuditFails(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:unpauseowner"
	const domain = "audit.example"
	insertTestMemberWithDomain(t, s, did, domain)
	if err := s.PauseDomain(ctx, domain, "bounces"); err != nil {
		t.Fatal(err)
	}
	at, why, _, err := s.GetDomainPauseInfo(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER reject_unpause_audit BEFORE INSERT ON operator_action_audit
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.UnpauseDomainAudited(ctx, did, domain, at, why, "did:plc:operator", "fixed"); err == nil {
		t.Fatal("audit failure did not reject unpause")
	}
	if _, _, paused, err := s.GetDomainPauseInfo(ctx, domain); err != nil || !paused {
		t.Fatalf("failed unpause changed the pause: %v, %v", paused, err)
	}
}
