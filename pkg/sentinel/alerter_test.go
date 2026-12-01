// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestPersistFiresInsertsAndDedups(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:alerter-test-aaaaaaaaaa"
	insertMember(t, s, did, "alerter.example")

	e := New(s, Config{
		Enabled:          true,
		AlertDedupWindow: 2 * time.Hour,
	}, nil)
	ctx := context.Background()
	now := time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)

	// First fire — inserts.
	n, err := e.PersistFires(ctx, did, []RuleResult{
		{RuleName: "volume_spike", Tier: TierYellow, Summary: "test", Metrics: map[string]any{"ratio": 3.2}},
	}, now)
	if err != nil {
		t.Fatalf("PersistFires #1: %v", err)
	}
	if n != 1 {
		t.Errorf("inserted = %d, want 1", n)
	}

	// Same fire 30min later — must dedup.
	n, err = e.PersistFires(ctx, did, []RuleResult{
		{RuleName: "volume_spike", Tier: TierYellow, Summary: "test"},
	}, now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("PersistFires #2: %v", err)
	}
	if n != 0 {
		t.Errorf("dedup expected zero inserts, got %d", n)
	}

	// Tier escalation — different (rule, tier) key, must NOT dedup.
	n, err = e.PersistFires(ctx, did, []RuleResult{
		{RuleName: "volume_spike", Tier: TierOrange, Summary: "escalated"},
	}, now.Add(45*time.Minute))
	if err != nil {
		t.Fatalf("PersistFires #3: %v", err)
	}
	if n != 1 {
		t.Errorf("escalation dedup bug: expected 1 insert, got %d", n)
	}

	// After dedup window expires, same (rule, tier) inserts again.
	n, err = e.PersistFires(ctx, did, []RuleResult{
		{RuleName: "volume_spike", Tier: TierYellow, Summary: "later"},
	}, now.Add(3*time.Hour))
	if err != nil {
		t.Fatalf("PersistFires #4: %v", err)
	}
	if n != 1 {
		t.Errorf("after dedup window, expected 1 insert, got %d", n)
	}

	alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: did})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(alerts) != 3 {
		t.Errorf("expected 3 total alerts, got %d", len(alerts))
	}
}

func TestPersistFiresEmptyInputIsNoOp(t *testing.T) {
	s := setupStore(t)
	e := New(s, Config{Enabled: true}, nil)
	n, err := e.PersistFires(context.Background(), "did:plc:x", nil, time.Now())
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if n != 0 {
		t.Errorf("empty input inserted %d", n)
	}
}

func TestResolveAlertsForRules(t *testing.T) {
	s := setupStore(t)
	did := "did:plc:resolver-test-aaaaaaaaa"
	insertMember(t, s, did, "resolver.example")
	e := New(s, Config{Enabled: true, AlertDedupWindow: time.Hour}, nil)
	ctx := context.Background()
	now := time.Date(2026, 5, 20, 14, 0, 0, 0, time.UTC)

	_, err := e.PersistFires(ctx, did, []RuleResult{
		{RuleName: "bounce_surge", Tier: TierOrange, Summary: "x"},
		{RuleName: "volume_spike", Tier: TierYellow, Summary: "y"},
	}, now)
	if err != nil {
		t.Fatalf("PersistFires: %v", err)
	}

	// Resolve volume_spike's alerts; bounce_surge stays active.
	e.ResolveAlertsForRules(ctx, did, []string{"volume_spike"}, now.Add(time.Hour))

	alerts, err := s.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{
		MemberDID:  did,
		ActiveOnly: true,
	})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(alerts) != 1 {
		t.Errorf("expected 1 active alert after resolve, got %d", len(alerts))
	}
	if len(alerts) == 1 && alerts[0].RuleName != "bounce_surge" {
		t.Errorf("expected bounce_surge to remain active, got %s", alerts[0].RuleName)
	}
}
