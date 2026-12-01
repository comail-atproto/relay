// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDomainInboundState_DefaultAndAtomicForwardTransition(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	const (
		did    = "did:plc:inboundowner1234567890"
		domain = "inbound.example"
	)
	insertTestMemberWithDomain(t, s, did, domain)

	state, err := s.GetDomainInboundStateForOwner(ctx, domain, did)
	if err != nil {
		t.Fatalf("GetDomainInboundStateForOwner: %v", err)
	}
	if state.DesiredMode != InboundModeExternal || state.EffectiveMode != InboundModeExternal || state.Version != 1 {
		t.Fatalf("default state = %+v, want external/external v1", state)
	}

	updated, err := s.ApplyDomainInboundChange(ctx, DomainInboundChange{
		Domain:           domain,
		ActorDID:         did,
		DesiredMode:      InboundModeForwardAll,
		EffectiveMode:    InboundModeForwardAll,
		TransitionStatus: InboundTransitionAwaitingDNS,
		ForwardTo:        "owner@example.net",
		ExpectedVersion:  state.Version,
		Reason:           "test transition",
	})
	if err != nil {
		t.Fatalf("ApplyDomainInboundChange: %v", err)
	}
	if updated.Version != 2 || updated.DesiredMode != InboundModeForwardAll || updated.EffectiveMode != InboundModeForwardAll {
		t.Fatalf("updated state = %+v", updated)
	}
	mode, target, found, err := s.GetDomainInboundRouting(ctx, domain)
	if err != nil || !found || mode != InboundModeForwardAll || target != "owner@example.net" {
		t.Fatalf("routing = mode=%q target=%q found=%v err=%v", mode, target, found, err)
	}
	var raw string
	if err := s.db.QueryRow(`SELECT forward_to FROM member_domains WHERE domain = ?`, domain).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "ENC:") || strings.Contains(raw, "owner@example.net") {
		t.Fatalf("forward target not encrypted at rest: %q", raw)
	}
	var events int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM domain_inbound_mode_events WHERE domain = ?`, domain).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("audit events = %d, want 1", events)
	}

	_, err = s.ApplyDomainInboundChange(ctx, DomainInboundChange{
		Domain: domain, ActorDID: did, DesiredMode: InboundModeNone,
		EffectiveMode: InboundModeNone, TransitionStatus: InboundTransitionActive,
		ExpectedVersion: 1,
	})
	if !errors.Is(err, ErrDomainInboundVersion) {
		t.Fatalf("stale write error = %v, want ErrDomainInboundVersion", err)
	}
}

func TestDomainInboundState_OwnerBoundaryAndDormantForward(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const (
		did    = "did:plc:inboundownerabcdefghij"
		domain = "owner-boundary.example"
	)
	insertTestMemberWithDomain(t, s, did, domain)
	if _, err := s.GetDomainInboundStateForOwner(ctx, domain, "did:plc:notowner"); !errors.Is(err, ErrDomainInboundNotOwned) {
		t.Fatalf("cross-owner read error = %v", err)
	}
	state, _ := s.GetDomainInboundStateForOwner(ctx, domain, did)
	forwarded, err := s.ApplyDomainInboundChange(ctx, DomainInboundChange{
		Domain: domain, ActorDID: did, DesiredMode: InboundModeForwardAll,
		EffectiveMode: InboundModeForwardAll, TransitionStatus: InboundTransitionActive,
		ForwardTo: "owner@example.net", ExpectedVersion: state.Version,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.ApplyDomainInboundChange(ctx, DomainInboundChange{
		Domain: domain, ActorDID: did, DesiredMode: InboundModeExternal,
		EffectiveMode: InboundModeExternal, TransitionStatus: InboundTransitionActive,
		ExpectedVersion: forwarded.Version,
	})
	if err != nil {
		t.Fatal(err)
	}
	mode, target, found, err := s.GetDomainInboundRouting(ctx, domain)
	if err != nil || !found || mode != InboundModeExternal || target != "" {
		t.Fatalf("dormant forwarding leaked into routing: mode=%q target=%q found=%v err=%v", mode, target, found, err)
	}
	md, err := s.GetMemberDomain(ctx, domain)
	if err != nil || md == nil || md.ForwardTo != "owner@example.net" {
		t.Fatalf("rollback target was not retained: md=%+v err=%v", md, err)
	}
}
