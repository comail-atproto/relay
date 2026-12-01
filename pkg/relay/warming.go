// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "time"

// Warming tier names. Exposed as package-level constants so callers (admin
// API, log lines, SMTP rejection text) share one spelling.
const (
	TierWarming = "warming"
	TierRamping = "ramping"
	TierWarmed  = "warmed"
)

// WarmingConfig holds IP warming / new-member rate limit configuration.
//
// New members pass through two reduced-cap tiers before reaching their
// configured per-member limits. This protects the shared relay IP's
// reputation from a brand-new member accidentally (or maliciously)
// blasting on day one.
//
//	age 0..WarmingPeriod        → WarmingHourly / WarmingDaily
//	age WarmingPeriod..RampingPeriod → RampingHourly / RampingDaily
//	age >= RampingPeriod        → member's configured HourlyLimit/DailyLimit
//
// Each tier's cap composes with the member's own limits via min(): if an
// operator has already set a tighter per-member cap, that wins. Tier caps
// never RAISE a member's limit, only lower it.
type WarmingConfig struct {
	WarmingPeriod time.Duration // warming tier duration (default 7 days)
	WarmingHourly int           // hourly cap during warming (default 5)
	WarmingDaily  int           // daily cap during warming (default 20)

	RampingPeriod time.Duration // ramping tier ends at this age (default 14 days)
	RampingHourly int           // hourly cap during ramping (default 20)
	RampingDaily  int           // daily cap during ramping (default 100)
}

// DefaultWarmingConfig returns sensible defaults for new-member warming.
// See WarmingConfig for the tier model.
func DefaultWarmingConfig() WarmingConfig {
	return WarmingConfig{
		WarmingPeriod: 7 * 24 * time.Hour,
		WarmingHourly: 2,
		WarmingDaily:  10,

		RampingPeriod: 14 * 24 * time.Hour,
		RampingHourly: 10,
		RampingDaily:  50,
	}
}

// DefaultInboxWarmingConfig limits new hosted Inbox mailboxes. They send from
// the already warmed comail.at domain, so they only need to stop mass sending
// from new accounts, not warm a new domain like Builders senders. Ordinary
// personal mail to a group of people must still fit in one hour.
func DefaultInboxWarmingConfig() WarmingConfig {
	return WarmingConfig{
		WarmingPeriod: 7 * 24 * time.Hour,
		WarmingHourly: 20,
		WarmingDaily:  100,

		RampingPeriod: 14 * 24 * time.Hour,
		RampingHourly: 50,
		RampingDaily:  300,
	}
}

// ValidWarmingTier reports whether s names one of the three warming
// tiers. Used to validate operator-supplied tier overrides before they
// reach the store or the tier resolver (chainlink #665).
func ValidWarmingTier(s string) bool {
	switch s {
	case TierWarming, TierRamping, TierWarmed:
		return true
	}
	return false
}

// MemberTierWithOverride resolves a member's warming tier honoring an
// explicit operator override (chainlink #665). A valid override
// (warming|ramping|warmed) is returned as-is, taking precedence over
// the age-based curve; empty or unrecognized values fall back to
// MemberTier so a corrupt column can never grant more than the
// age-based tier would.
func MemberTierWithOverride(cfg WarmingConfig, override string, memberCreatedAt, now time.Time) string {
	if ValidWarmingTier(override) {
		return override
	}
	return MemberTier(cfg, memberCreatedAt, now)
}

// EffectiveDomainOverride resolves the warming-tier override that governs a
// single domain's per-domain gate (chainlink #1223): the per-domain override
// wins when set, else the account-level override, else "" (age-based). This
// lets an operator pin one domain without touching the account or the
// member's other (or future) domains. With no per-domain override it returns
// the account override verbatim, so pre-#1223 behavior is unchanged.
func EffectiveDomainOverride(domainOverride, accountOverride string) string {
	if ValidWarmingTier(domainOverride) {
		return domainOverride
	}
	return accountOverride
}

// warmingTierRank orders the warming tiers so an override can be compared to a
// natural tier: warming < ramping < warmed. Unknown/"" sorts lowest.
var warmingTierRank = map[string]int{
	TierWarming: 0,
	TierRamping: 1,
	TierWarmed:  2,
}

// TierAtLeast reports whether tier a is at or above tier b in the warming
// progression (chainlink #1224). Used to forbid an operator override from
// DEMOTING a domain below its natural (age-based) tier: overrides may only
// advance or hold, never throttle a healthy domain down by accident. A
// deliberate throttle is a separate, purpose-built mechanism (the domain
// pause evaluator), not an overload of the warming override.
func TierAtLeast(a, b string) bool {
	return warmingTierRank[a] >= warmingTierRank[b]
}

// MemberTier reports which warming tier a member of the given age is in.
// Returns one of TierWarming, TierRamping, TierWarmed. Ages below zero
// (future-dated createdAt — never legitimate) collapse to TierWarming so
// a clock-skewed row can never accidentally bypass the caps.
func MemberTier(cfg WarmingConfig, memberCreatedAt, now time.Time) string {
	age := now.Sub(memberCreatedAt)
	if age < 0 {
		return TierWarming
	}
	if age < cfg.WarmingPeriod {
		return TierWarming
	}
	if age < cfg.RampingPeriod {
		return TierRamping
	}
	return TierWarmed
}

// WarmingTotalDays is the length of the warming window in whole days —
// the day number on which a member reaches full configured limits.
// Derived from RampingPeriod (the same constant MemberTier graduates on)
// so the "Day N of M" counter, the tier curve, and SMTP enforcement all
// agree on M. Defaults to 14.
func WarmingTotalDays(cfg WarmingConfig) int {
	return int(cfg.RampingPeriod / (24 * time.Hour))
}

// WarmingDay reports the 1-based day a member of the given age is on
// within the warming window, clamped to [1, WarmingTotalDays]. Day 1 is
// the member's first day. On the graduation day and after it pins to the
// total (Day 14 of 14, never Day 15), so the counter can never claim a
// day beyond the window the relay actually enforces.
//
// This is the single authoritative derivation: callers pass the same
// now/UTC clock that drives MemberTier, so the displayed day number and
// the enforced tier are computed from one input and cannot disagree
// across timezones or a UTC-vs-local boundary (chainlink #849). The
// client renders the result verbatim rather than recomputing elapsed
// days in the browser.
//
// Future-dated createdAt (age < 0 — clock skew, never legitimate)
// collapses to Day 1, matching MemberTier's fail-to-warming stance.
func WarmingDay(cfg WarmingConfig, memberCreatedAt, now time.Time) int {
	total := WarmingTotalDays(cfg)
	age := now.Sub(memberCreatedAt)
	if age < 0 {
		return 1
	}
	day := int(age/(24*time.Hour)) + 1
	if day < 1 {
		return 1
	}
	if day > total {
		return total
	}
	return day
}

// TierCaps returns the tier-specific hourly/daily caps, ignoring the
// member's own limits. Returns (0, 0) — meaning "no tier-imposed cap" —
// for the warmed tier. Callers compose with the member's limits via min().
func TierCaps(cfg WarmingConfig, tier string) (hourly, daily int) {
	switch tier {
	case TierWarming:
		return cfg.WarmingHourly, cfg.WarmingDaily
	case TierRamping:
		return cfg.RampingHourly, cfg.RampingDaily
	default:
		return 0, 0
	}
}

// WarmingLimits computes the effective rate limits for a member based on
// their age. During the warming and ramping tiers, caps are reduced. After
// ramping, the member's configured limits are used as-is.
//
// Composition rule: the tier cap and the member's own limit are combined
// with min(). A tier cap never raises a member's configured limit.
func WarmingLimits(cfg WarmingConfig, memberCreatedAt, now time.Time, memberHourly, memberDaily int) (hourly, daily int) {
	return WarmingLimitsWithOverride(cfg, "", memberCreatedAt, now, memberHourly, memberDaily)
}

// WarmingLimitsWithOverride is WarmingLimits with an explicit operator
// tier override applied first (chainlink #665): a valid override pins
// the tier regardless of age; empty/invalid overrides resolve by age.
// The min() composition rule is unchanged — an override to a lower
// tier reduces an old member's caps, and an override never raises a
// member's own tighter configured limit.
func WarmingLimitsWithOverride(cfg WarmingConfig, override string, memberCreatedAt, now time.Time, memberHourly, memberDaily int) (hourly, daily int) {
	tier := MemberTierWithOverride(cfg, override, memberCreatedAt, now)
	if tier == TierWarmed {
		return memberHourly, memberDaily
	}
	tierHourly, tierDaily := TierCaps(cfg, tier)
	return min(tierHourly, memberHourly), min(tierDaily, memberDaily)
}

// WarmingLimitsForPolicy computes effective rate limits with Osprey
// label-derived policy applied. If the policy is nil, behavior is
// identical to WarmingLimits. Supports:
//   - SkipWarming: bypass the warming/ramping curve entirely (highly_trusted)
//   - HourlyLimitMultiplier: scale the final hourly limit (burst_warming
//     sets 0.5, future rules can compose by further multiplying)
//
// The multiplier never scales the daily limit — rate-limit throttles
// express "catch bursts within an hour", not "punish sustained activity".
// Daily is the member's ceiling regardless of short-term labels.
func WarmingLimitsForPolicy(cfg WarmingConfig, memberCreatedAt, now time.Time, memberHourly, memberDaily int, policy *LabelPolicy) (hourly, daily int) {
	return WarmingLimitsForPolicyWithOverride(cfg, "", memberCreatedAt, now, memberHourly, memberDaily, policy)
}

// WarmingLimitsForPolicyWithOverride is WarmingLimitsForPolicy with an
// explicit operator tier override applied (chainlink #665). Precedence:
// a valid override pins the tier and BEATS the label-derived
// SkipWarming bypass — an explicit operator action outranks label
// heuristics, otherwise a highly_trusted label would silently undo a
// manual demotion. HourlyLimitMultiplier still composes afterward,
// exactly as it does on the non-override path.
func WarmingLimitsForPolicyWithOverride(cfg WarmingConfig, override string, memberCreatedAt, now time.Time, memberHourly, memberDaily int, policy *LabelPolicy) (hourly, daily int) {
	hourly, daily, _ = WarmingLimitsAndTierForPolicy(cfg, override, memberCreatedAt, now, memberHourly, memberDaily, policy)
	return
}

// WarmingLimitsAndTierForPolicy resolves the tier once for both enforcement
// and reporting. A valid operator override takes precedence over policy.
func WarmingLimitsAndTierForPolicy(cfg WarmingConfig, override string, memberCreatedAt, now time.Time, memberHourly, memberDaily int, policy *LabelPolicy) (hourly, daily int, tier string) {
	tier = MemberTierWithOverride(cfg, override, memberCreatedAt, now)
	if policy != nil && policy.SkipWarming && !ValidWarmingTier(override) {
		tier = TierWarmed
	}
	hourly, daily = WarmingLimitsWithOverride(cfg, tier, memberCreatedAt, now, memberHourly, memberDaily)
	if policy != nil && policy.HourlyLimitMultiplier > 0 && policy.HourlyLimitMultiplier != 1.0 {
		scaled := int(float64(hourly) * policy.HourlyLimitMultiplier)
		if scaled < 1 {
			// Never drop to zero — a 0 limit silently blocks everything.
			// Label policy is meant to throttle, not suspend. Suspension
			// is a separate, explicit outcome via LabelPolicy.Suspended.
			scaled = 1
		}
		hourly = scaled
	}
	return
}
