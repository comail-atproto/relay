// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestMemberHealthNotifierPersistsLifecycleTransitions(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:health", "https://example.com/hook")
	now := time.Date(2026, 8, 12, 20, 0, 0, 0, time.UTC)
	notifier := NewMemberHealthNotifier(NewEmitter(store, WithClock(func() time.Time { return now })))
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: "did:plc:health", Status: relaystore.StatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: "did:plc:health", Domain: "example.com", CreatedAt: now,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	store.SetMemberStateNotifier(notifier)
	if err := relaystoretest.UpdateMemberStatus(ctx, store, "did:plc:health", relaystore.StatusSuspended, "manual review"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}
	if err := store.PauseDomain(ctx, "example.com", "bounce threshold"); err != nil {
		t.Fatalf("PauseDomain: %v", err)
	}

	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:health", 0, 20, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries = %d, want 2", len(deliveries))
	}
	types := map[string]Payload{}
	for _, delivery := range deliveries {
		var payload Payload
		if err := json.Unmarshal(delivery.Payload, &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		types[payload.Type] = payload
	}
	if got := types[relaystore.WebhookEventAccountSuspended]; got.Data["reasonCode"] != ReasonAccountSuspended {
		t.Errorf("account.suspended payload = %+v", got)
	}
	if got := types[relaystore.WebhookEventDomainPaused]; got.MemberDomain != "example.com" || got.Data["reasonCode"] != ReasonDomainPaused {
		t.Errorf("domain.paused payload = %+v", got)
	}
}

// TestMemberHealthNotifierEmitsDomainVerifiedOnce is the push half of
// domain.verified: a domain crossing into the verified state enqueues one
// domain.verified delivery per subscribed endpoint, in the same transaction
// as the pull-side row, and a repeated verification adds nothing.
func TestMemberHealthNotifierEmitsDomainVerifiedOnce(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	const did = "did:plc:verifiedpush"
	mustCreateEndpoint(t, store, did, "https://example.com/all")
	filter, err := relaystore.NormalizeEventFilter(relaystore.WebhookEventDomainVerified)
	if err != nil {
		t.Fatalf("NormalizeEventFilter: %v", err)
	}
	secret, _ := relaystore.NewWebhookSecret()
	if _, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: did, URL: "https://example.com/verified-only", Secret: secret,
		EventFilter: filter, Active: relaystore.WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	legacySecret, _ := relaystore.NewWebhookSecret()
	if _, err := store.CreateWebhookEndpoint(ctx, &relaystore.WebhookEndpoint{
		MemberDID: did, URL: "https://example.com/legacy", Secret: legacySecret,
		EventFilter: relaystore.LegacyWebhookDeliveryEventFilter, Active: relaystore.WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("CreateWebhookEndpoint legacy: %v", err)
	}
	store.SetMemberStateNotifier(NewMemberHealthNotifier(NewEmitter(store)))

	now := time.Now().UTC()
	domain := &relaystore.MemberDomain{
		DID: did, Domain: "verified.example", CreatedAt: now,
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}
	if err := relaystoretest.AddVerifiedDomainEffect(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusPending, CreatedAt: now, UpdatedAt: now,
	}, domain); err != nil {
		t.Fatalf("EnrollVerifiedMember: %v", err)
	}
	if err := relaystoretest.AddVerifiedDomainEffect(ctx, store, nil, domain); err == nil {
		t.Fatal("re-verification succeeded, want refusal")
	}

	pull, err := store.ListRelayEventsByCursor(ctx, relaystore.ListRelayEventsByCursorFilter{
		SenderDID: did,
		Selectors: []relaystore.EventTypeSelector{{ActionName: relaystore.RelayEventDomainVerified}},
	})
	if err != nil || len(pull) != 1 {
		t.Fatalf("pull rows = %d, err = %v; want 1", len(pull), err)
	}

	deliveries, err := store.ListWebhookDeliveries(ctx, did, 0, 20, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries = %d, want 2 (wildcard + explicit filter, not legacy)", len(deliveries))
	}
	wantEventID := fmt.Sprintf("evt_%d", pull[0].ID)
	for _, delivery := range deliveries {
		if delivery.EventType != relaystore.WebhookEventDomainVerified {
			t.Errorf("event type = %q", delivery.EventType)
		}
		var payload Payload
		if err := json.Unmarshal(delivery.Payload, &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		if payload.Type != relaystore.WebhookEventDomainVerified || payload.MemberDID != did || payload.MemberDomain != "verified.example" {
			t.Errorf("payload envelope = %+v", payload)
		}
		// Push and pull name the same event: data.eventId is the pull id.
		if payload.Data["eventId"] != wantEventID {
			t.Errorf("data.eventId = %v, want %q", payload.Data["eventId"], wantEventID)
		}
		if payload.Data["verifiedAt"] != pull[0].EventTimestamp.UTC().Format(time.RFC3339) {
			t.Errorf("data.verifiedAt = %v, want pull timestamp", payload.Data["verifiedAt"])
		}
		allowed := map[string]bool{"reasonCode": true, "domain": true, "eventId": true, "verifiedAt": true, "summary": true}
		for k := range payload.Data {
			if !allowed[k] {
				t.Errorf("unexpected data key %q in domain.verified payload", k)
			}
		}
	}
}

func TestMemberHealthNotifierDeduplicatesSubmissionGateByHour(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:health", "https://example.com/hook")
	now := time.Date(2026, 8, 12, 20, 15, 0, 0, time.UTC)
	notifier := NewMemberHealthNotifier(NewEmitter(store, WithClock(func() time.Time { return now })), WithClock(func() time.Time { return now }))

	for i := 0; i < 3; i++ {
		notifier.SubmissionGate(ctx, SubmissionGate{
			MemberDID: "did:plc:health", Domain: "example.com",
			ReasonCode: ReasonOspreyAutoSuspended, Temporary: false,
			Summary:     "Sending is blocked by an active safety policy.",
			Remediation: "Open your Comail status page and contact support if the traffic is expected.",
		})
	}
	now = now.Add(time.Hour)
	notifier.SubmissionGate(ctx, SubmissionGate{
		MemberDID: "did:plc:health", Domain: "example.com",
		ReasonCode: ReasonOspreyAutoSuspended, Temporary: false,
		Summary: "Sending is blocked by an active safety policy.",
	})

	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:health", 0, 20, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("deliveries = %d, want one per hour (2)", len(deliveries))
	}
	for _, delivery := range deliveries {
		if delivery.EventType != relaystore.WebhookEventSubmissionRejected {
			t.Errorf("event type = %q, want submission.rejected", delivery.EventType)
		}
	}
}

func TestMemberHealthNotifierDescribesEffectivePolicyApplyAndClear(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:health", "https://example.com/hook")
	notifier := NewMemberHealthNotifier(NewEmitter(store))

	notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health", Label: "auto_suspended", Active: true,
		SendingBlocked: true, PolicyStateKnown: true, PolicyEnforced: true, SourceID: "policy-apply",
	})
	notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health", Label: "auto_suspended", Active: false,
		PolicyStateKnown: true, PolicyEnforced: true, SourceID: "policy-clear",
	})
	notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health", Label: "domain_spray_suspended", Active: true,
		AccountClass: relaystore.AccountClassEnterprise, SendingBlocked: false, PolicyStateKnown: true, PolicyEnforced: true,
		SourceID: "enterprise-policy-apply",
	})
	notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health", Label: "auto_suspended", Active: false,
		SendingBlocked: true, PolicyStateKnown: true, PolicyEnforced: true, SourceID: "policy-clear-still-blocked",
	})

	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:health", 0, 20, 0)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(deliveries) != 4 {
		t.Fatalf("deliveries = %d, want 4", len(deliveries))
	}
	seenEffects := map[string]bool{}
	for _, delivery := range deliveries {
		var payload Payload
		if err := json.Unmarshal(delivery.Payload, &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		effect, _ := payload.Data["effect"].(string)
		seenEffects[effect] = true
		if effect == "sending_blocked" && payload.Data["sendingBlocked"] != true {
			t.Errorf("blocked payload = %+v", payload)
		}
		if effect == "enterprise_exception_applied" && payload.Data["sendingBlocked"] != false {
			t.Errorf("enterprise payload = %+v", payload)
		}
	}
	for _, effect := range []string{"sending_blocked", "sending_restored", "sending_still_blocked", "enterprise_exception_applied"} {
		if !seenEffects[effect] {
			t.Errorf("missing effect %q in %+v", effect, seenEffects)
		}
	}
}

func TestContentSprayPolicyNotificationDetails(t *testing.T) {
	for _, tc := range []struct {
		name, class, effect string
		active, blocked     bool
	}{
		{"standard apply", relaystore.AccountClassStandard, "sending_blocked", true, true},
		{"standard clear", relaystore.AccountClassStandard, "sending_restored", false, false},
		{"other gate remains", relaystore.AccountClassStandard, "sending_still_blocked", false, true},
		{"enterprise apply", relaystore.AccountClassEnterprise, "enterprise_exception_applied", true, false},
		{"enterprise clear", relaystore.AccountClassEnterprise, "enterprise_exception_cleared", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason, effect, remediation := policyNotificationDetails(relay.PolicyTransition{
				Label: "content_spray_extreme", AccountClass: tc.class, Active: tc.active,
				SendingBlocked: tc.blocked, PolicyStateKnown: true, PolicyEnforced: true,
			})
			if reason != "osprey_content_spray_extreme" || effect != tc.effect || remediation == "" {
				t.Fatalf("details = %q, %q, %q; want content spray reason and %q", reason, effect, remediation, tc.effect)
			}
		})
	}
}

func TestMemberHealthNotifierDoesNotClaimUnenforcedPolicyBlocksSending(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:health-unenforced", "https://example.com/hook")
	notifier := NewMemberHealthNotifier(NewEmitter(store))

	if err := notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health-unenforced", Domain: "example.com",
		Label: "auto_suspended", Active: true, PolicyEnforced: false,
		SendingBlocked: false, PolicyStateKnown: false, SourceID: "policy-unenforced",
	}); err != nil {
		t.Fatalf("NotifyPolicyTransition: %v", err)
	}
	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:health-unenforced", 0, 10, 0)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("deliveries=%d err=%v", len(deliveries), err)
	}
	var payload Payload
	if err := json.Unmarshal(deliveries[0].Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Data["effect"] != "policy_observed_unenforced" || payload.Data["sendingBlocked"] != false || payload.Data["policyEnforced"] != false {
		t.Fatalf("payload=%+v, want explicit unenforced observation", payload)
	}
}

func TestMemberHealthNotifierDoesNotClaimRestorationForUnknownClear(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:health-unknown-clear", "https://example.com/hook")
	notifier := NewMemberHealthNotifier(NewEmitter(store))

	if err := notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:health-unknown-clear", Domain: "example.com",
		Label: "auto_suspended", Active: false, PolicyEnforced: true,
		SendingBlocked: false, PolicyStateKnown: false, SourceID: "lagged-clear-revalidation-unavailable",
	}); err != nil {
		t.Fatalf("NotifyPolicyTransition: %v", err)
	}
	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:health-unknown-clear", 0, 10, 0)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("deliveries=%d err=%v", len(deliveries), err)
	}
	var payload Payload
	if err := json.Unmarshal(deliveries[0].Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Data["effect"] != "effective_policy_unknown" || payload.Data["policyStateKnown"] != false {
		t.Fatalf("payload=%+v, want explicit unknown clear without sending_restored", payload)
	}
}

func TestPolicyNotificationDetailsDoesNotClaimModifierRestorationFromReapplyOrUnknownState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		transition relay.PolicyTransition
		wantEffect string
	}{
		{
			name: "burst warming reapplied",
			transition: relay.PolicyTransition{Label: "burst_warming", Active: false, PolicyEnforced: true,
				PolicyStateKnown: true, HourlyLimitMultiplier: 0.5},
			wantEffect: "hourly_limit_still_reduced",
		},
		{
			name: "burst warming authority unavailable",
			transition: relay.PolicyTransition{Label: "burst_warming", Active: false, PolicyEnforced: true,
				PolicyStateKnown: false},
			wantEffect: "effective_policy_unknown",
		},
		{
			name: "high trust reapplied",
			transition: relay.PolicyTransition{Label: "highly_trusted", Active: false, PolicyEnforced: true,
				PolicyStateKnown: true, SkipWarming: true},
			wantEffect: "warming_bypass_still_active",
		},
		{
			name: "high trust authority unavailable",
			transition: relay.PolicyTransition{Label: "highly_trusted", Active: false, PolicyEnforced: true,
				PolicyStateKnown: false},
			wantEffect: "effective_policy_unknown",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, effect, _ := policyNotificationDetails(tc.transition)
			if effect != tc.wantEffect {
				t.Fatalf("effect = %q, want %q", effect, tc.wantEffect)
			}
		})
	}
}

func TestMemberHealthNotifierIncludesAuthoritativeModifierState(t *testing.T) {
	store := newDispatcherTestStore(t)
	ctx := context.Background()
	mustCreateEndpoint(t, store, "did:plc:modifierstate", "https://example.com/hook")
	notifier := NewMemberHealthNotifier(NewEmitter(store))

	if err := notifier.NotifyPolicyTransition(ctx, relay.PolicyTransition{
		MemberDID: "did:plc:modifierstate", Domain: "example.com",
		Label: "burst_warming", Active: false, PolicyEnforced: true, PolicyStateKnown: true,
		HourlyLimitMultiplier: 0.5, SkipWarming: true, SourceID: "lagged-modifier-clear",
	}); err != nil {
		t.Fatalf("NotifyPolicyTransition: %v", err)
	}
	deliveries, err := store.ListWebhookDeliveries(ctx, "did:plc:modifierstate", 0, 10, 0)
	if err != nil || len(deliveries) != 1 {
		t.Fatalf("deliveries=%d err=%v", len(deliveries), err)
	}
	var payload Payload
	if err := json.Unmarshal(deliveries[0].Payload, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Data["effect"] != "hourly_limit_still_reduced" ||
		payload.Data["hourlyLimitMultiplier"] != 0.5 || payload.Data["skipWarming"] != true {
		t.Fatalf("payload=%+v, want full authoritative modifier state", payload)
	}
}
