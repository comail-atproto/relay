// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import "github.com/comail-atproto/comail-relay/pkg/relaystore"

// PickTier returns the highest-severity tier across a set of rule
// fires. Empty input returns green. Used by the tick loop to roll
// every fired rule into the profile's overall tier.
func PickTier(results []RuleResult) string {
	tier := TierGreen
	for _, r := range results {
		tier = maxTier(tier, r.Tier)
	}
	return tier
}

// TransitionDecision is the engine's per-profile output once it has
// evaluated rules and decided what to do with the tier.
type TransitionDecision struct {
	// NewTier is the tier the profile should sit at after this tick.
	// Same as current when no transition fires.
	NewTier string

	// ResetCleanWindows reports whether the engine should zero the
	// profile's clean_windows counter. Always true when any rule
	// fired this tick.
	ResetCleanWindows bool
}

// DecideTransition computes the next tier given the current profile
// state, the set of rules that just fired, and the de-escalation
// step counts. atRotation flips behavior:
//
//   - Mid-window (atRotation = false): only escalation is allowed.
//     A tier can only go UP between rotations; de-escalation requires
//     the clean-window streak to be evaluated, which happens at
//     rotation.
//   - At rotation (atRotation = true): the engine has just folded the
//     completed window into the EMAs. If the window had non-zero
//     sends AND no rules fired during it, we increment the streak;
//     once the streak hits the per-tier threshold we step down one
//     level. The "non-zero sends" requirement is the doc's "demonstrate
//     clean behavior under load, not just go silent" — see decision
//     doc § "Orange auto-resolve feedback loop".
func DecideTransition(
	profile relaystore.SentinelProfile,
	fires []RuleResult,
	atRotation bool,
	hadSendsThisWindow bool,
	yellowAutoResolveWindows int64,
	orangeAutoResolveWindows int64,
) TransitionDecision {
	current := profile.Tier
	if current == "" {
		current = TierGreen
	}
	highest := PickTier(fires)

	// Escalation can happen any tick.
	if tierRank(highest) > tierRank(current) {
		return TransitionDecision{
			NewTier:           highest,
			ResetCleanWindows: true,
		}
	}

	// Any rule fire at the current tier or below still resets the
	// clean-window counter — the sender is producing fresh anomalies.
	if len(fires) > 0 {
		return TransitionDecision{
			NewTier:           current,
			ResetCleanWindows: true,
		}
	}

	// No fires this tick. Mid-window: nothing to do.
	if !atRotation {
		return TransitionDecision{NewTier: current}
	}

	// Rotation, no fires this tick, no fires this window. Check the
	// "under load" gate; an empty window doesn't count.
	if !hadSendsThisWindow {
		return TransitionDecision{NewTier: current}
	}

	// Eligible for de-escalation. We've already persisted the new
	// clean_windows counter (engine increments after this call). Use
	// the post-increment value to compare against the per-tier
	// threshold.
	postIncrement := profile.CleanWindows + 1
	switch current {
	case TierYellow:
		if postIncrement >= yellowAutoResolveWindows {
			return TransitionDecision{NewTier: TierGreen}
		}
	case TierOrange:
		if postIncrement >= orangeAutoResolveWindows {
			return TransitionDecision{NewTier: TierYellow}
		}
	case TierRed:
		// Red de-escalation is operator-driven (per the doc). Engine
		// must NOT auto-step red→orange.
	}
	return TransitionDecision{NewTier: current}
}
