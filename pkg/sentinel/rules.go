// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Detection rules. Each rule is a pure function of the sender's
// profile + (optional) per-hour baseline + override-adjusted thresholds.
// Rules return the most severe RuleResult they reached, or nil when
// nothing triggered.
//
// All rules respect the EMA maturity gate from the decision doc:
// EMA-relative rules are suppressed until the profile has completed
// at least `MinWindowsForEmaRules` rotations. Absolute-threshold rules
// (bounce_surge red, complaint_surge red, new_sender_velocity,
// list_washing) fire unconditionally so a sender ramping up to
// abuse-level volumes can't hide behind the warmup gate.

import (
	"fmt"
	"math"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Tier constants. Ordering reflects severity (compare via tierRank).
const (
	TierGreen  = "green"
	TierYellow = "yellow"
	TierOrange = "orange"
	TierRed    = "red"
)

// tierRank maps a tier name to an ordering rank; higher is more severe.
// Unknown tiers (including empty) rank as green.
func tierRank(t string) int {
	switch t {
	case TierRed:
		return 3
	case TierOrange:
		return 2
	case TierYellow:
		return 1
	default:
		return 0
	}
}

// maxTier returns the more severe of two tiers.
func maxTier(a, b string) string {
	if tierRank(a) >= tierRank(b) {
		return a
	}
	return b
}

// Thresholds carries the configurable cutoffs each rule checks against.
// Values are populated from config.json's sentinel.thresholds block;
// DefaultThresholds() returns the decision-doc defaults.
type Thresholds struct {
	VolumeSpikeYellow float64
	VolumeSpikeOrange float64
	VolumeSpikeRed    float64

	// BounceRateAbsoluteRed is the always-active red threshold for the
	// bounce_surge rule (rate >= this fires red regardless of EMA
	// maturity). EMA-relative yellow/orange use 2x/3x ema_bounce_rate
	// with rate >= 5%/8% floors.
	BounceRateAbsoluteRed float64

	// ComplaintRateAbsoluteRed is the always-active red threshold for
	// complaint_surge.
	ComplaintRateAbsoluteRed float64

	// ContentDupeRatioOrange — fingerprint-uniqueness ratio (unique /
	// total) below which content_duplication fires orange (>90% dupes
	// in the window).
	ContentDupeRatioOrange float64

	// ContentDupeRatioYellow — ratio below which content_duplication
	// fires yellow. Defaults to 0.30 per the doc.
	ContentDupeRatioYellow float64

	// ContentDupeRatioRed — ratio below which content_duplication
	// fires red AND volume > 50/hr.
	ContentDupeRatioRed float64

	// RecipientEntropyDropOrange — fraction-of-EMA-entropy below which
	// recipient_concentration fires orange (<25% of normal entropy).
	RecipientEntropyDropOrange float64

	// RecipientEntropyDropYellow — fraction-of-EMA-entropy below which
	// it fires yellow (<50%).
	RecipientEntropyDropYellow float64

	// OffHoursMultiplierYellow/Orange/Red — current volume vs
	// hour-of-day baseline. 5x/10x/20x per the doc.
	OffHoursMultiplierYellow float64
	OffHoursMultiplierOrange float64
	OffHoursMultiplierRed    float64

	// ListWashingYellow/Orange/Red — fraction of unique recipients
	// that bounced (0..1).
	ListWashingYellow float64
	ListWashingOrange float64
	ListWashingRed    float64

	// TransactionalBypassYellow/Orange/Red are the share of a window's
	// sends that overrode an unsubscribe suppression before the
	// transactional_bypass rule fires. The rule's absolute floors keep
	// a few legitimate login links from alarming.
	TransactionalBypassYellow float64
	TransactionalBypassOrange float64
	TransactionalBypassRed    float64
}

// mergeThresholds returns a new Thresholds with each field taken from
// `partial` when non-zero and from `defaults` otherwise. Lets operators
// override individual cutoffs in config.json without having to specify
// the entire struct.
func mergeThresholds(partial, defaults Thresholds) Thresholds {
	pick := func(p, d float64) float64 {
		if p > 0 {
			return p
		}
		return d
	}
	return Thresholds{
		VolumeSpikeYellow:          pick(partial.VolumeSpikeYellow, defaults.VolumeSpikeYellow),
		VolumeSpikeOrange:          pick(partial.VolumeSpikeOrange, defaults.VolumeSpikeOrange),
		VolumeSpikeRed:             pick(partial.VolumeSpikeRed, defaults.VolumeSpikeRed),
		BounceRateAbsoluteRed:      pick(partial.BounceRateAbsoluteRed, defaults.BounceRateAbsoluteRed),
		ComplaintRateAbsoluteRed:   pick(partial.ComplaintRateAbsoluteRed, defaults.ComplaintRateAbsoluteRed),
		ContentDupeRatioYellow:     pick(partial.ContentDupeRatioYellow, defaults.ContentDupeRatioYellow),
		ContentDupeRatioOrange:     pick(partial.ContentDupeRatioOrange, defaults.ContentDupeRatioOrange),
		ContentDupeRatioRed:        pick(partial.ContentDupeRatioRed, defaults.ContentDupeRatioRed),
		RecipientEntropyDropYellow: pick(partial.RecipientEntropyDropYellow, defaults.RecipientEntropyDropYellow),
		RecipientEntropyDropOrange: pick(partial.RecipientEntropyDropOrange, defaults.RecipientEntropyDropOrange),
		OffHoursMultiplierYellow:   pick(partial.OffHoursMultiplierYellow, defaults.OffHoursMultiplierYellow),
		OffHoursMultiplierOrange:   pick(partial.OffHoursMultiplierOrange, defaults.OffHoursMultiplierOrange),
		OffHoursMultiplierRed:      pick(partial.OffHoursMultiplierRed, defaults.OffHoursMultiplierRed),
		ListWashingYellow:          pick(partial.ListWashingYellow, defaults.ListWashingYellow),
		ListWashingOrange:          pick(partial.ListWashingOrange, defaults.ListWashingOrange),
		ListWashingRed:             pick(partial.ListWashingRed, defaults.ListWashingRed),
		TransactionalBypassYellow:  pick(partial.TransactionalBypassYellow, defaults.TransactionalBypassYellow),
		TransactionalBypassOrange:  pick(partial.TransactionalBypassOrange, defaults.TransactionalBypassOrange),
		TransactionalBypassRed:     pick(partial.TransactionalBypassRed, defaults.TransactionalBypassRed),
	}
}

// DefaultThresholds matches the decision document. Operators tune via
// the sentinel.thresholds block in config.json.
func DefaultThresholds() Thresholds {
	return Thresholds{
		VolumeSpikeYellow:          3.0,
		VolumeSpikeOrange:          6.0,
		VolumeSpikeRed:             12.0,
		BounceRateAbsoluteRed:      0.15,
		ComplaintRateAbsoluteRed:   0.005,
		ContentDupeRatioYellow:     0.30,
		ContentDupeRatioOrange:     0.10,
		ContentDupeRatioRed:        0.05,
		RecipientEntropyDropYellow: 0.50,
		RecipientEntropyDropOrange: 0.25,
		OffHoursMultiplierYellow:   5.0,
		OffHoursMultiplierOrange:   10.0,
		OffHoursMultiplierRed:      20.0,
		ListWashingYellow:          0.30,
		ListWashingOrange:          0.50,
		ListWashingRed:             0.70,
		TransactionalBypassYellow:  0.25,
		TransactionalBypassOrange:  0.50,
		TransactionalBypassRed:     0.75,
	}
}

// RuleResult is the per-rule output the tick loop persists when not
// deduplicated. Metrics carries rule-specific values for the alert
// payload rendered by operator dashboards and the admin endpoint.
type RuleResult struct {
	RuleName string
	Tier     string
	Summary  string
	Metrics  map[string]any
}

// RuleContext is the read-only input each rule sees. Built fresh each
// tick by the engine; rules MUST NOT mutate any field.
type RuleContext struct {
	Profile                   relaystore.SentinelProfile
	Now                       time.Time
	MemberAge                 time.Duration // now - member.CreatedAt
	HourlyBaseline            *relaystore.SentinelHourlyBaseline
	BaselineHasObservation    bool    // false on cold sender for the current hour
	ThresholdMult             float64 // product of active overrides
	Allowlisted               bool    // if true, no rules fire
	Thresholds                Thresholds
	MinWindowsForEmaRules     int64
	MinSendsForDetection      int64
	ListWashingMinUnique      int64 // at least this many unique recipients before list_washing fires
	ListWashingUniqueAttempts int64
	ListWashingUniqueBounces  int64
	// ApprovedHourlyLimit is set only for an operator-approved enterprise
	// sender. Billing plans never supply this volume-only exception.
	ApprovedHourlyLimit int

	// CurrentRecipientEntropy is the Shannon entropy of the IN-PROGRESS
	// window's recipient-domain distribution, computed live by the
	// engine each tick. The recipient_concentration rule compares this
	// against the profile's smoothed EMARecipientEntropy baseline.
	// Zero when the current window has no recipient-domain data yet.
	CurrentRecipientEntropy float64
}

// MaturityReached reports whether the profile has accumulated enough
// completed windows with sends for EMA-relative rules to fire. Idle
// windows carry no behavioral observation and do not advance maturity.
func (rc RuleContext) MaturityReached() bool {
	return rc.Profile.CompletedWindows >= rc.MinWindowsForEmaRules
}

// withinApprovedVolume compares the window with the approved allowance for
// each UTC hour it covers. Relay's fixed-hour limiter remains authoritative;
// a Sentinel window spanning the reset can contain two legitimate bursts.
func (rc RuleContext) withinApprovedVolume() bool {
	if rc.ApprovedHourlyLimit <= 0 || rc.Profile.WindowSends <= 0 ||
		rc.Profile.WindowStart.IsZero() || rc.Now.Before(rc.Profile.WindowStart) {
		return false
	}
	first := rc.Profile.WindowStart.UTC().Truncate(time.Hour)
	last := rc.Now.UTC().Truncate(time.Hour)
	hours := int64(last.Sub(first)/time.Hour) + 1
	limit := int64(rc.ApprovedHourlyLimit)
	if hours > math.MaxInt64/limit {
		return false
	}
	return rc.Profile.WindowSends <= hours*limit
}

// effectiveBounceRate is the bounce rate observed in the current window
// (window_bounces / window_sends), guarded against div-by-zero.
func (rc RuleContext) effectiveBounceRate() float64 {
	if rc.Profile.WindowSends <= 0 {
		return 0
	}
	return float64(rc.Profile.WindowBounces) / float64(rc.Profile.WindowSends)
}

func (rc RuleContext) effectiveComplaintRate() float64 {
	if rc.Profile.WindowSends <= 0 {
		return 0
	}
	return float64(rc.Profile.WindowComplaints) / float64(rc.Profile.WindowSends)
}

// EvaluateAll runs every rule and returns the fires for alert persistence.
func EvaluateAll(rc RuleContext) []RuleResult {
	if rc.Allowlisted {
		return nil
	}
	rules := []func(RuleContext) *RuleResult{
		ruleVolumeSpike,
		ruleBounceSurge,
		ruleComplaintSurge,
		ruleRecipientConcentration,
		ruleContentDuplication,
		ruleOffHoursBurst,
		ruleNewSenderVelocity,
		ruleListWashing,
		ruleTransactionalBypass,
	}
	var out []RuleResult
	for _, r := range rules {
		if res := r(rc); res != nil {
			out = append(out, *res)
		}
	}
	return out
}

// applyMult scales an upper-bound threshold (rule fires when `value >=
// threshold`) by the override multiplier. Multiplier > 1 makes the
// rule LESS likely to fire — the standard "trust this sender more"
// knob — by raising the threshold the value must clear.
func applyMult(base, mult float64) float64 {
	if mult <= 0 {
		return base
	}
	return base * mult
}

// applyMultLow scales a lower-bound threshold (rule fires when `value
// < threshold`) by the override multiplier. Multiplier > 1 makes the
// rule LESS likely to fire by SHRINKING the threshold the value must
// fall below.
//
// applyMult and applyMultLow exist as distinct helpers because mixing
// them is a real footgun: using applyMult on a ratio threshold inverts
// the override's intent (a "trust more" override would make the rule
// fire MORE eagerly). Each rule must pick the right helper for the
// shape of its comparison.
func applyMultLow(base, mult float64) float64 {
	if mult <= 0 {
		return base
	}
	return base / mult
}

// ruleVolumeSpike fires when the current window's send count is N times
// the EMA baseline. EMA-relative only — suppressed until maturity.
func ruleVolumeSpike(rc RuleContext) *RuleResult {
	if rc.withinApprovedVolume() {
		return nil
	}
	if !rc.MaturityReached() {
		return nil
	}
	if rc.Profile.WindowSends < rc.MinSendsForDetection {
		return nil
	}
	baseline := rc.Profile.EMAHourlyVolume
	if baseline <= 0 {
		return nil
	}
	ratio := float64(rc.Profile.WindowSends) / baseline
	red := applyMult(rc.Thresholds.VolumeSpikeRed, rc.ThresholdMult)
	orange := applyMult(rc.Thresholds.VolumeSpikeOrange, rc.ThresholdMult)
	yellow := applyMult(rc.Thresholds.VolumeSpikeYellow, rc.ThresholdMult)
	tier := ""
	switch {
	case ratio >= red:
		tier = TierRed
	case ratio >= orange:
		tier = TierOrange
	case ratio >= yellow:
		tier = TierYellow
	}
	if tier == "" {
		return nil
	}
	return &RuleResult{
		RuleName: "volume_spike",
		Tier:     tier,
		Summary:  fmt.Sprintf("volume %dx baseline (sends=%d, ema=%.1f)", int(ratio), rc.Profile.WindowSends, baseline),
		Metrics: map[string]any{
			"window_sends":      rc.Profile.WindowSends,
			"ema_hourly_volume": baseline,
			"ratio":             ratio,
		},
	}
}

// ruleBounceSurge fires when the bounce rate is anomalous. The red
// tier is an absolute threshold (BounceRateAbsoluteRed, default 15%)
// that fires regardless of maturity. Yellow/orange require maturity
// and use EMA-relative cutoffs.
func ruleBounceSurge(rc RuleContext) *RuleResult {
	if rc.Profile.WindowSends < rc.MinSendsForDetection {
		return nil
	}
	rate := rc.effectiveBounceRate()
	redAbs := applyMult(rc.Thresholds.BounceRateAbsoluteRed, rc.ThresholdMult)
	// Red — always active.
	if rate >= redAbs {
		return &RuleResult{
			RuleName: "bounce_surge",
			Tier:     TierRed,
			Summary:  fmt.Sprintf("bounce rate %.1f%% >= absolute red threshold %.1f%%", rate*100, redAbs*100),
			Metrics: map[string]any{
				"bounce_rate":    rate,
				"window_sends":   rc.Profile.WindowSends,
				"window_bounces": rc.Profile.WindowBounces,
				"absolute_red":   redAbs,
			},
		}
	}
	if !rc.MaturityReached() {
		return nil
	}
	baseline := rc.Profile.EMABounceRate
	if baseline <= 0 {
		return nil
	}
	ratio := rate / baseline
	// orange: rate > 3x EMA AND rate > 8%
	// yellow: rate > 2x EMA AND rate > 5%
	if ratio >= applyMult(3.0, rc.ThresholdMult) && rate >= 0.08 {
		return &RuleResult{
			RuleName: "bounce_surge",
			Tier:     TierOrange,
			Summary:  fmt.Sprintf("bounce rate %.1f%% (%.1fx ema)", rate*100, ratio),
			Metrics: map[string]any{
				"bounce_rate":     rate,
				"ema_bounce_rate": baseline,
				"ratio":           ratio,
			},
		}
	}
	if ratio >= applyMult(2.0, rc.ThresholdMult) && rate >= 0.05 {
		return &RuleResult{
			RuleName: "bounce_surge",
			Tier:     TierYellow,
			Summary:  fmt.Sprintf("bounce rate %.1f%% (%.1fx ema)", rate*100, ratio),
			Metrics: map[string]any{
				"bounce_rate":     rate,
				"ema_bounce_rate": baseline,
				"ratio":           ratio,
			},
		}
	}
	return nil
}

// ruleComplaintSurge mirrors ruleBounceSurge for FBL complaints. Red
// absolute is much tighter (0.5% complaint rate is high in deliverability
// terms).
func ruleComplaintSurge(rc RuleContext) *RuleResult {
	if rc.Profile.WindowSends < rc.MinSendsForDetection {
		return nil
	}
	rate := rc.effectiveComplaintRate()
	redAbs := applyMult(rc.Thresholds.ComplaintRateAbsoluteRed, rc.ThresholdMult)
	if rate >= redAbs {
		return &RuleResult{
			RuleName: "complaint_surge",
			Tier:     TierRed,
			Summary:  fmt.Sprintf("complaint rate %.2f%% >= absolute red %.2f%%", rate*100, redAbs*100),
			Metrics: map[string]any{
				"complaint_rate":    rate,
				"window_sends":      rc.Profile.WindowSends,
				"window_complaints": rc.Profile.WindowComplaints,
			},
		}
	}
	if !rc.MaturityReached() {
		return nil
	}
	baseline := rc.Profile.EMAComplaintRate
	// Orange — rate >= 0.3% absolute. Threshold scaled by override mult.
	if rate >= applyMult(0.003, rc.ThresholdMult) {
		return &RuleResult{
			RuleName: "complaint_surge",
			Tier:     TierOrange,
			Summary:  fmt.Sprintf("complaint rate %.2f%% (ema %.3f%%)", rate*100, baseline*100),
			Metrics: map[string]any{
				"complaint_rate":     rate,
				"ema_complaint_rate": baseline,
			},
		}
	}
	if baseline > 0 && rate >= 2*baseline*rc.ThresholdMultOrOne() && rate >= 0.001 {
		return &RuleResult{
			RuleName: "complaint_surge",
			Tier:     TierYellow,
			Summary:  fmt.Sprintf("complaint rate %.3f%% (>=2x ema %.3f%%)", rate*100, baseline*100),
			Metrics: map[string]any{
				"complaint_rate":     rate,
				"ema_complaint_rate": baseline,
			},
		}
	}
	return nil
}

// ThresholdMultOrOne returns the override multiplier, defaulting to 1
// when no override is active. Convenience for inline ratio comparisons.
func (rc RuleContext) ThresholdMultOrOne() float64 {
	if rc.ThresholdMult <= 0 {
		return 1.0
	}
	return rc.ThresholdMult
}

// ruleRecipientConcentration fires when the in-progress window's
// recipient-domain entropy is significantly lower than the sender's
// smoothed baseline (they're suddenly firing everything at fewer
// destinations than usual). Compares CurrentRecipientEntropy (computed
// live by the engine from the per-window recipient_domains counters)
// against EMARecipientEntropy (smoothed across completed windows).
//
// EMA-relative; suppressed until maturity. A baseline of zero means we
// have no signal yet — first windows of a profile never fire this.
func ruleRecipientConcentration(rc RuleContext) *RuleResult {
	if rc.Profile.WindowSends < rc.MinSendsForDetection {
		return nil
	}
	if !rc.MaturityReached() {
		return nil
	}
	baseline := rc.Profile.EMARecipientEntropy
	if baseline <= 0 {
		// No historical entropy to compare against yet.
		return nil
	}
	live := rc.CurrentRecipientEntropy
	if live <= 0 {
		// Sender hit one domain this window — that's the "single domain"
		// collapse the doc red-flags. Treat as red regardless of multiplier
		// (entropy can't get any lower than zero).
		return &RuleResult{
			RuleName: "recipient_concentration",
			Tier:     TierRed,
			Summary:  fmt.Sprintf("recipient entropy collapsed to 0 (baseline %.2f bits)", baseline),
			Metrics: map[string]any{
				"current_entropy": live,
				"ema_baseline":    baseline,
			},
		}
	}
	// The drop thresholds are FRACTIONS of baseline (live < frac *
	// baseline). A "loosen" override should SHRINK the fraction so live
	// must be even more collapsed before firing — applyMultLow.
	orangeCut := applyMultLow(rc.Thresholds.RecipientEntropyDropOrange, rc.ThresholdMult)
	yellowCut := applyMultLow(rc.Thresholds.RecipientEntropyDropYellow, rc.ThresholdMult)
	if live < orangeCut*baseline {
		return &RuleResult{
			RuleName: "recipient_concentration",
			Tier:     TierOrange,
			Summary:  fmt.Sprintf("recipient entropy %.2f bits (<%.0f%% of baseline %.2f)", live, orangeCut*100, baseline),
			Metrics: map[string]any{
				"current_entropy": live,
				"ema_baseline":    baseline,
				"drop_fraction":   live / baseline,
			},
		}
	}
	if live < yellowCut*baseline {
		return &RuleResult{
			RuleName: "recipient_concentration",
			Tier:     TierYellow,
			Summary:  fmt.Sprintf("recipient entropy %.2f bits (<%.0f%% of baseline %.2f)", live, yellowCut*100, baseline),
			Metrics: map[string]any{
				"current_entropy": live,
				"ema_baseline":    baseline,
				"drop_fraction":   live / baseline,
			},
		}
	}
	return nil
}

// ruleContentDuplication fires when the unique-fingerprints ratio drops.
// Always-active rule (no maturity gate) because it doesn't depend on
// EMAs — it reads the current window's counters directly.
func ruleContentDuplication(rc RuleContext) *RuleResult {
	if rc.Profile.WindowTotalFingerprints < rc.MinSendsForDetection {
		return nil
	}
	total := rc.Profile.WindowTotalFingerprints
	unique := rc.Profile.WindowUniqueFingerprints
	if total <= 0 {
		return nil
	}
	ratio := float64(unique) / float64(total)
	// Ratio thresholds use applyMultLow — a "loosen" override (mult > 1)
	// SHRINKS the threshold so the ratio has to be even smaller to fire.
	red := applyMultLow(rc.Thresholds.ContentDupeRatioRed, rc.ThresholdMult)
	if ratio < red && rc.Profile.WindowSends > 50 {
		return &RuleResult{
			RuleName: "content_duplication",
			Tier:     TierRed,
			Summary:  fmt.Sprintf("content uniqueness %.1f%% with volume %d/hr", ratio*100, rc.Profile.WindowSends),
			Metrics: map[string]any{
				"unique_fingerprints": unique,
				"total_fingerprints":  total,
				"ratio":               ratio,
				"window_sends":        rc.Profile.WindowSends,
			},
		}
	}
	if ratio < applyMultLow(rc.Thresholds.ContentDupeRatioOrange, rc.ThresholdMult) {
		return &RuleResult{
			RuleName: "content_duplication",
			Tier:     TierOrange,
			Summary:  fmt.Sprintf("content uniqueness %.1f%% (>90%% duplicates)", ratio*100),
			Metrics: map[string]any{
				"unique_fingerprints": unique,
				"total_fingerprints":  total,
				"ratio":               ratio,
			},
		}
	}
	if ratio < applyMultLow(rc.Thresholds.ContentDupeRatioYellow, rc.ThresholdMult) {
		return &RuleResult{
			RuleName: "content_duplication",
			Tier:     TierYellow,
			Summary:  fmt.Sprintf("content uniqueness %.1f%%", ratio*100),
			Metrics: map[string]any{
				"unique_fingerprints": unique,
				"total_fingerprints":  total,
				"ratio":               ratio,
			},
		}
	}
	return nil
}

// ruleOffHoursBurst compares the current window's volume to the EMA
// baseline for this hour-of-day. Requires a baseline observation; cold
// (hour, member) pairs return nil so a new sender can't fire this just
// by sending during an hour they haven't touched yet.
func ruleOffHoursBurst(rc RuleContext) *RuleResult {
	if rc.withinApprovedVolume() {
		return nil
	}
	if rc.Profile.WindowSends < rc.MinSendsForDetection {
		return nil
	}
	if !rc.MaturityReached() || !rc.BaselineHasObservation || rc.HourlyBaseline == nil {
		return nil
	}
	baseline := rc.HourlyBaseline.EMAVolume
	if baseline <= 0 {
		return nil
	}
	ratio := float64(rc.Profile.WindowSends) / baseline
	red := applyMult(rc.Thresholds.OffHoursMultiplierRed, rc.ThresholdMult)
	orange := applyMult(rc.Thresholds.OffHoursMultiplierOrange, rc.ThresholdMult)
	yellow := applyMult(rc.Thresholds.OffHoursMultiplierYellow, rc.ThresholdMult)
	tier := ""
	switch {
	case ratio >= red:
		tier = TierRed
	case ratio >= orange:
		tier = TierOrange
	case ratio >= yellow:
		tier = TierYellow
	}
	if tier == "" {
		return nil
	}
	return &RuleResult{
		RuleName: "off_hours_burst",
		Tier:     tier,
		Summary:  fmt.Sprintf("hour %d volume %dx baseline (sends=%d, baseline=%.1f)", rc.Now.UTC().Hour(), int(ratio), rc.Profile.WindowSends, baseline),
		Metrics: map[string]any{
			"hour_of_day":   rc.Now.UTC().Hour(),
			"window_sends":  rc.Profile.WindowSends,
			"hour_baseline": baseline,
			"ratio":         ratio,
		},
	}
}

// ruleNewSenderVelocity fires when a member in their first 48h sends
// at high volume. No maturity gate — this catches suspicious early
// ramp-ups before the EMA has any data.
//
// Intentionally bypasses the global MinSendsForDetection floor: the
// rule's tier thresholds (5/8/10 sends) are the floor. Non-positive
// member age (clock skew or tests with a fake clock at or before the
// member's CreatedAt) is treated as "not a new sender" and never fires.
func ruleNewSenderVelocity(rc RuleContext) *RuleResult {
	if rc.withinApprovedVolume() {
		return nil
	}
	if rc.MemberAge <= 0 || rc.MemberAge > 48*time.Hour {
		return nil
	}
	// Fixed early-life thresholds treat 5+ window sends as yellow, 8+ as
	// orange, and 10+ as red. The relay's warming rate limiter enforces the
	// hard cap. This rule fires earlier as a behavioural signal.
	switch {
	case rc.Profile.WindowSends >= 10:
		return &RuleResult{
			RuleName: "new_sender_velocity",
			Tier:     TierRed,
			Summary:  fmt.Sprintf("new sender (age %s) hitting hourly limit (%d sends)", rc.MemberAge.Round(time.Minute), rc.Profile.WindowSends),
			Metrics: map[string]any{
				"window_sends": rc.Profile.WindowSends,
				"member_age_h": rc.MemberAge.Hours(),
			},
		}
	case rc.Profile.WindowSends >= 8:
		return &RuleResult{
			RuleName: "new_sender_velocity",
			Tier:     TierOrange,
			Summary:  fmt.Sprintf("new sender (age %s) sustained high volume (%d sends/hr)", rc.MemberAge.Round(time.Minute), rc.Profile.WindowSends),
			Metrics: map[string]any{
				"window_sends": rc.Profile.WindowSends,
				"member_age_h": rc.MemberAge.Hours(),
			},
		}
	case rc.Profile.WindowSends >= 5:
		return &RuleResult{
			RuleName: "new_sender_velocity",
			Tier:     TierYellow,
			Summary:  fmt.Sprintf("new sender (age %s) ramping (%d sends/hr)", rc.MemberAge.Round(time.Minute), rc.Profile.WindowSends),
			Metrics: map[string]any{
				"window_sends": rc.Profile.WindowSends,
				"member_age_h": rc.MemberAge.Hours(),
			},
		}
	}
	return nil
}

// ruleListWashing fires when a high fraction of attempted recipients
// bounce. Always-active rule. Requires the context to be populated
// with the recipient-attempt aggregates (engine queries the store
// before evaluation using the configured lookback window).
func ruleListWashing(rc RuleContext) *RuleResult {
	if rc.ListWashingUniqueAttempts < rc.ListWashingMinUnique {
		return nil
	}
	if rc.ListWashingUniqueAttempts == 0 {
		return nil
	}
	frac := float64(rc.ListWashingUniqueBounces) / float64(rc.ListWashingUniqueAttempts)
	red := applyMult(rc.Thresholds.ListWashingRed, rc.ThresholdMult)
	orange := applyMult(rc.Thresholds.ListWashingOrange, rc.ThresholdMult)
	yellow := applyMult(rc.Thresholds.ListWashingYellow, rc.ThresholdMult)
	tier := ""
	switch {
	case frac >= red:
		tier = TierRed
	case frac >= orange:
		tier = TierOrange
	case frac >= yellow:
		tier = TierYellow
	}
	if tier == "" {
		return nil
	}
	return &RuleResult{
		RuleName: "list_washing",
		Tier:     tier,
		Summary:  fmt.Sprintf("%d/%d (%.0f%%) unique recipients bounced", rc.ListWashingUniqueBounces, rc.ListWashingUniqueAttempts, frac*100),
		Metrics: map[string]any{
			"unique_attempts": rc.ListWashingUniqueAttempts,
			"unique_bounces":  rc.ListWashingUniqueBounces,
			"bounce_fraction": frac,
		},
	}
}

// Transactional bypass floors: the minimum bypassed recipients in a window
// before each tier can fire. A few login links to unsubscribed users are
// legitimate; bulk mail wearing a transactional tag is the abuse shape.
const (
	transactionalBypassFloorYellow = 10
	transactionalBypassFloorOrange = 25
	transactionalBypassFloorRed    = 50
)

// ruleTransactionalBypass fires when a large share of a window's sends
// overrode an unsubscribe suppression because they claimed a user-initiated
// transactional category. Each tier needs both its share and its absolute
// floor. It only alerts: a hard cap would drop legitimate login links.
// Always active, so a new sender cannot hide behind maturity.
func ruleTransactionalBypass(rc RuleContext) *RuleResult {
	bypasses := rc.Profile.WindowSuppressionBypasses
	if bypasses < transactionalBypassFloorYellow || rc.Profile.WindowSends <= 0 {
		return nil
	}
	ratio := float64(bypasses) / float64(rc.Profile.WindowSends)
	red := applyMult(rc.Thresholds.TransactionalBypassRed, rc.ThresholdMult)
	orange := applyMult(rc.Thresholds.TransactionalBypassOrange, rc.ThresholdMult)
	yellow := applyMult(rc.Thresholds.TransactionalBypassYellow, rc.ThresholdMult)
	tier := ""
	switch {
	case bypasses >= transactionalBypassFloorRed && ratio >= red:
		tier = TierRed
	case bypasses >= transactionalBypassFloorOrange && ratio >= orange:
		tier = TierOrange
	case bypasses >= transactionalBypassFloorYellow && ratio >= yellow:
		tier = TierYellow
	}
	if tier == "" {
		return nil
	}
	return &RuleResult{
		RuleName: relaystore.SentinelRuleTransactionalBypass,
		Tier:     tier,
		Summary:  fmt.Sprintf("%d of %d sends bypassed an unsubscribe suppression (%.0f%%)", bypasses, rc.Profile.WindowSends, ratio*100),
		Metrics: map[string]any{
			"window_suppression_bypasses": bypasses,
			"window_sends":                rc.Profile.WindowSends,
			"bypass_ratio":                ratio,
		},
	}
}
