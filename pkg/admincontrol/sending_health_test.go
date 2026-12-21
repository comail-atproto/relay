// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestSendingHealthDistinguishesObservedAndEnforcedOspreyPolicy(t *testing.T) {
	policy := &relay.LabelPolicy{DomainSpraySuspended: true, ContentSpraySuspended: true, Suspended: true}
	gates := ospreySendingGates(policy, relaystore.AccountClassEnterprise)
	got := map[string]bool{}
	for _, gate := range gates {
		got[gate.Code] = gate.Blocks
	}
	if len(gates) != 3 || !got["osprey_auto_suspended"] || got["osprey_domain_spray_suspended"] || got["osprey_content_spray_extreme"] {
		t.Fatalf("enterprise gates = %+v", gates)
	}
	gates = ospreySendingGates(policy, relaystore.AccountClassStandard)
	for _, gate := range gates {
		if !gate.Blocks {
			t.Fatalf("standard gate is not enforced: %+v", gate)
		}
	}
}

func TestSendingHealthShowsPauseAndKeepsOtherBlocksAfterUnpause(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:web:member.example"
	const first, second = "first.example.test", "second.example.test"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise}); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{first, second} {
		if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{DID: did, Domain: domain, APIKeyHash: []byte("fixture"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.PauseDomain(ctx, second, "bounce threshold"); err != nil {
		t.Fatal(err)
	}
	var suspended bool
	runtime := NewRuntime(RuntimeOptions{Store: store, OspreyPolicy: func(context.Context, string) (*relay.LabelPolicy, error) {
		return &relay.LabelPolicy{DomainSpraySuspended: true, Suspended: suspended}, nil
	}})
	health, err := runtime.GetMemberSendingHealth(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.ListPausedSendingDomains(ctx, "")
	if err != nil || len(page.Domains) != 1 || page.Domains[0].Domain != second || page.Domains[0].DID != did || page.Next != "" {
		t.Fatalf("paused domains = %+v, %v", page, err)
	}
	d := health.Domains[second]
	if !health.Domains[first].CanSend || d.CanSend || !d.PauseRecorded || d.PausedAt.IsZero() || d.PauseReason != "bounce threshold" {
		t.Fatalf("health = %+v", health)
	}
	if len(d.Notifications) != 4 || d.Notifications[0].Event != relaystore.WebhookEventDomainPaused || d.Notifications[0].Status != "no_matching_endpoint" {
		t.Fatalf("notifications = %+v", d.Notifications)
	}
	if err := runtime.UnpauseSendingDomain(ctx, did, second, d.PausedAt, d.PauseReason, "addressed cause", "did:web:operator.example"); err != nil {
		t.Fatal(err)
	}
	suspended = true
	health, err = runtime.GetMemberSendingHealth(ctx, did)
	if err != nil {
		t.Fatal(err)
	}
	if d := health.Domains[second]; d.PauseRecorded || d.CanSend {
		t.Fatalf("unpause bypassed a separate Osprey block: %+v", health)
	}
}
