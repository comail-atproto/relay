// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestDecideTransitionEscalationMidWindow(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierGreen}
	fires := []RuleResult{{Tier: TierOrange, RuleName: "bounce_surge"}}
	d := DecideTransition(p, fires, false, false, 2, 4)
	if d.NewTier != TierOrange {
		t.Errorf("NewTier = %s, want orange", d.NewTier)
	}
	if !d.ResetCleanWindows {
		t.Error("ResetCleanWindows = false, want true")
	}
}

func TestDecideTransitionMidWindowDoesNotDeEscalate(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierOrange, CleanWindows: 100}
	d := DecideTransition(p, nil, false, false, 2, 4)
	if d.NewTier != TierOrange {
		t.Errorf("mid-window with no fires should hold tier, got %s", d.NewTier)
	}
}

func TestDecideTransitionDeEscalationAtRotation(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierYellow, CleanWindows: 1}
	// At rotation, no fires, window had sends, post-increment = 2 → de-escalate
	d := DecideTransition(p, nil, true, true, 2, 4)
	if d.NewTier != TierGreen {
		t.Errorf("NewTier = %s, want green (auto-resolve)", d.NewTier)
	}
}

func TestDecideTransitionEmptyWindowDoesNotDeEscalate(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierYellow, CleanWindows: 1}
	// At rotation, no fires, but window had NO sends → must not de-escalate
	d := DecideTransition(p, nil, true, false, 2, 4)
	if d.NewTier != TierYellow {
		t.Errorf("empty window should hold tier, got %s", d.NewTier)
	}
}

func TestDecideTransitionRedNeverAutoDeEscalates(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierRed, CleanWindows: 100}
	d := DecideTransition(p, nil, true, true, 2, 4)
	if d.NewTier != TierRed {
		t.Errorf("red must require operator action, got %s", d.NewTier)
	}
}

func TestDecideTransitionOrangeStepsDownToYellow(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierOrange, CleanWindows: 3}
	// post-increment = 4 → meets threshold
	d := DecideTransition(p, nil, true, true, 2, 4)
	if d.NewTier != TierYellow {
		t.Errorf("orange→yellow expected, got %s", d.NewTier)
	}
}

func TestDecideTransitionFiringRulesResetCleanWindows(t *testing.T) {
	p := relaystore.SentinelProfile{Tier: TierYellow, CleanWindows: 10}
	fires := []RuleResult{{Tier: TierYellow, RuleName: "volume_spike"}}
	d := DecideTransition(p, fires, false, false, 2, 4)
	if !d.ResetCleanWindows {
		t.Error("rule fire at current tier should reset clean_windows")
	}
	if d.NewTier != TierYellow {
		t.Errorf("tier shouldn't change on same-tier fire, got %s", d.NewTier)
	}
}

func TestTierChangeLogReportsDirectionFromAppliedTiers(t *testing.T) {
	store := setupStore(t)
	const did = "did:plc:tier-log"
	insertMember(t, store, did, "sender.test")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := store.RecordSentinelSubmission(t.Context(), did, 1, "", now); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{store: store}
	var logs bytes.Buffer
	writer := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(writer) })
	for _, tc := range []struct {
		name, prior string
		clean       int64
		fires       []RuleResult
		rotation    bool
		want        string
	}{
		{"normalize empty", "", 0, nil, false, "from=green to=green escalation=false deescalation=false"},
		{"escalate", TierGreen, 0, []RuleResult{{Tier: TierOrange, RuleName: "volume_spike"}}, false, "from=green to=orange escalation=true deescalation=false"},
		{"orange recovers", TierOrange, 3, nil, true, "from=orange to=yellow escalation=false deescalation=true"},
		{"yellow recovers", TierYellow, 1, nil, true, "from=yellow to=green escalation=false deescalation=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			profile := relaystore.SentinelProfile{MemberDID: did, Tier: tc.prior, CleanWindows: tc.clean}
			decision := DecideTransition(profile, tc.fires, tc.rotation, true, 2, 4)
			if err := engine.applyTierChange(t.Context(), profile, decision, tc.fires, now); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(logs.String(), "sentinel.tier_change: did="+did+" "+tc.want) {
				t.Errorf("tier transition log = %q, want %q", logs.String(), tc.want)
			}
			saved, err := store.GetSentinelProfile(t.Context(), did)
			if err != nil {
				t.Fatal(err)
			}
			if saved.Tier != decision.NewTier || saved.CleanWindows != 0 {
				t.Errorf("saved transition = %+v, want tier %s and a fresh clean-window count", saved, decision.NewTier)
			}
		})
	}
}
