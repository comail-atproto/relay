// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Default reputation thresholds for the domain-pause evaluator.
// These mirror the Resend deliverability guide's "watch metrics"
// (https://resend.com/docs/knowledge-base/warming-up):
//
//   - Bounce rate above ~4-5% will get the IP flagged by major receivers.
//     We use 5% (slightly more permissive than Resend's 4%) to avoid
//     false-positives from a single bad day; #419's original tuning.
//   - Spam complaint rate above 0.08% will get the IP delisted by
//     Postmaster Tools. The free tier uses a tighter 0.05% because
//     free-tier members have less skin in the game and are statistically
//     more likely to be the source of a complaint spike — protecting the
//     shared IP for paying members justifies a faster trigger.
//
// Defined as named constants (not magic numbers in NewDomainPauseEvaluator)
// so the values are greppable, documented, and a single edit changes both
// the evaluator and the test expectations.
const (
	DefaultBounceRateThreshold     = 0.05   // 5% bounce rate
	DefaultComplaintRateThreshold  = 0.0008 // 0.08% complaint rate (paid)
	FreeTierComplaintRateThreshold = 0.0005 // 0.05% complaint rate (free)
	MinHardBouncesForPause         = int64(3)
)

// DomainPauseEvaluator is the chainlink #419 + #580 auto-trigger. A
// periodic background loop that iterates every active member domain,
// computes the per-domain bounce rate AND FBL complaint rate over a
// rolling window, and calls Store.PauseDomain when either signal
// breaches the configured threshold.
//
// Why a periodic check (vs. inline on every bounce): the DSN inbound
// path (cmd/relay/inbound.go) only exposes memberDID + recipient, not
// the sender domain that originally sent the bouncing message.
// Plumbing sender_domain through the bounce path is invasive and
// brittle. A periodic per-domain evaluation reads the existing
// messages + feedback_events tables (both already carry message_id
// linking back to from_addr) without touching the bounce-recording
// flow at all.
//
// Pairs with the manual pause infrastructure from the #419 foundation
// PR (#601): Store.PauseDomain / UnpauseDomain / GetDomainPauseInfo
// + the WarmupSender pause gate. This evaluator is what actually
// pulls the trigger when reputation deteriorates.
//
// Bounce + complaint are evaluated in series within a single tick:
// bounce first (cheaper query, historically the dominant signal),
// complaint second. The first metric to breach wins — the pause
// reason names which metric tripped so the operator UI can show
// "auto-pause: bounce rate ..." or "auto-pause: complaint rate ...".
type DomainPauseEvaluator struct {
	store                 pauseEvaluatorStore
	bounceThreshold       float64 // bounce rate that triggers pause (e.g. 0.05)
	complaintThreshold    float64 // default complaint rate threshold (e.g. 0.0008)
	complaintThresholdFor func(memberDID, domain string) float64
	minSends              int64         // minimum sends in window before evaluation (e.g. 10)
	window                time.Duration // rolling window for stats (e.g. 24h)
	interval              time.Duration // cadence of the periodic check (e.g. 15m)
	metrics               domainReputationMetrics
	now                   func() time.Time
}

// pauseEvaluatorStore is the narrow interface the evaluator uses.
// Defined here (not in relaystore) so tests can fake the dependency
// without touching the real DB. Production wires the real
// *relaystore.Store, which implements all five methods.
type pauseEvaluatorStore interface {
	ListMembersWithDomains(ctx context.Context) ([]relaystore.MemberWithDomainSummary, error)
	GetMessageCountsForDomain(ctx context.Context, memberDID, domain string, since time.Time) (total int64, bounced int64, err error)
	GetComplaintCountForDomain(ctx context.Context, memberDID, domain string, since time.Time) (int64, error)
	GetDomainPauseInfo(ctx context.Context, domain string) (pausedAt time.Time, reason string, paused bool, err error)
	PauseDomain(ctx context.Context, domain, reason string) error
}

// domainReputationMetrics is the narrow metrics interface used by the
// evaluator. Lets tests inject a recorder without depending on the full
// *Metrics surface; production passes *Metrics (which satisfies it
// via SetDomainBounceRate / SetDomainComplaintRate).
type domainReputationMetrics interface {
	SetDomainBounceRate(domain string, rate float64)
	SetDomainComplaintRate(domain string, rate float64)
}

// noopReputationMetrics is the fallback when no metrics recorder is
// configured. Lets the evaluator work in tests + bootstrap paths
// without a Prometheus registry.
type noopReputationMetrics struct{}

func (noopReputationMetrics) SetDomainBounceRate(string, float64)    {}
func (noopReputationMetrics) SetDomainComplaintRate(string, float64) {}

// DomainPauseConfig configures the evaluator. Empty/zero fields fall
// back to sensible defaults that match the conservative thresholds in
// chainlink #419 + #580 (5% bounce rate, 0.08% complaint rate, 10
// message minimum, 24-hour window, 15-minute check cadence).
type DomainPauseConfig struct {
	Store              pauseEvaluatorStore
	BounceThreshold    float64 // default DefaultBounceRateThreshold
	ComplaintThreshold float64 // default DefaultComplaintRateThreshold
	// ComplaintThresholdFor, if non-nil, is consulted per (memberDID, domain)
	// to derive a tier-aware threshold. Returning 0 means "use the default".
	// Wires up to plan tiers once parent chainlink #550 lands the
	// WarmingConfigByPlan / per-member plan column work; until then,
	// production leaves this nil and the default applies to every domain.
	ComplaintThresholdFor func(memberDID, domain string) float64
	MinSends              int64         // default 10
	Window                time.Duration // default 24h
	Interval              time.Duration // default 15m
	Metrics               domainReputationMetrics
	Now                   func() time.Time
}

// NewDomainPauseEvaluator constructs an evaluator with the given
// config. Callers must call Start to begin the periodic loop.
func NewDomainPauseEvaluator(cfg DomainPauseConfig) *DomainPauseEvaluator {
	bounceThreshold := cfg.BounceThreshold
	if bounceThreshold <= 0 {
		bounceThreshold = DefaultBounceRateThreshold
	}
	complaintThreshold := cfg.ComplaintThreshold
	if complaintThreshold <= 0 {
		complaintThreshold = DefaultComplaintRateThreshold
	}
	minSends := cfg.MinSends
	if minSends <= 0 {
		minSends = 10
	}
	window := cfg.Window
	if window <= 0 {
		window = 24 * time.Hour
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = noopReputationMetrics{}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &DomainPauseEvaluator{
		store:                 cfg.Store,
		bounceThreshold:       bounceThreshold,
		complaintThreshold:    complaintThreshold,
		complaintThresholdFor: cfg.ComplaintThresholdFor,
		minSends:              minSends,
		window:                window,
		interval:              interval,
		metrics:               metrics,
		now:                   now,
	}
}

// Start runs the periodic loop until ctx is done. Non-blocking; the
// loop runs in a goroutine. The first evaluation fires immediately
// (not after a one-interval delay) so a relay restart picks up any
// already-bad domains within seconds.
//
// Wrapped in GoSafe (chainlink #602): a panic inside the loop —
// poisoned store row, regression in relaystore, nil deref in a
// metrics implementation — must not propagate to the runtime and
// crash the entire relay process. GoSafe recovers, logs, and counts
// the panic so an operator can investigate without an outage.
func (e *DomainPauseEvaluator) Start(ctx context.Context) {
	GoSafe("domain_pause.loop", func() { e.loop(ctx) })
}

func (e *DomainPauseEvaluator) loop(ctx context.Context) {
	// Tick once at startup so a domain that was already over-threshold
	// at process boot gets paused on the same boot, not after a 15min
	// wait. This matters specifically for crash-recovery: if the relay
	// crashed mid-spike, the post-restart auto-pause should kick in
	// immediately rather than letting another 15 min of bad sends fly.
	e.EvaluateOnce(ctx)

	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.EvaluateOnce(ctx)
		}
	}
}

// EvaluateOnce runs a single sweep across every member domain. Exposed
// (vs. private) so tests can drive the evaluator without a real
// goroutine + ticker. Errors per-domain are logged but never returned —
// one bad domain shouldn't halt the sweep.
func (e *DomainPauseEvaluator) EvaluateOnce(ctx context.Context) {
	members, err := e.store.ListMembersWithDomains(ctx)
	if err != nil {
		log.Printf("domain_pause.list_members_error: %v", err)
		return
	}
	for _, m := range members {
		for _, d := range m.Domains {
			if err := e.evaluateDomain(ctx, m.DID, m.Plan, d); err != nil {
				log.Printf("domain_pause.eval_error: did=%s plan=%s domain=%s err=%v",
					m.DID, m.Plan, d, err)
			}
		}
	}
}

// evaluateDomain is the per-(member,domain) decision. Idempotent —
// already-paused domains are skipped (the manual-unpause path is the
// only way back to unpaused; the auto layer never unpauses, by
// design, so a human always reviews before sends resume).
//
// Evaluation order within a tick: bounce rate first, then complaint
// rate. The first metric to breach pauses the domain and short-circuits
// the rest of the evaluation. This ordering is deterministic and
// reflected in the pause-reason string.
func (e *DomainPauseEvaluator) evaluateDomain(ctx context.Context, memberDID, plan, domain string) error {
	_, _, alreadyPaused, err := e.store.GetDomainPauseInfo(ctx, domain)
	if err != nil {
		return fmt.Errorf("get pause info: %w", err)
	}
	if alreadyPaused {
		return nil
	}

	bounceThreshold := e.bounceThreshold
	minSends := e.minSends

	since := e.now().Add(-e.window)
	total, bounced, err := e.store.GetMessageCountsForDomain(ctx, memberDID, domain, since)
	if err != nil {
		return fmt.Errorf("get message counts: %w", err)
	}

	// Guard against zero-denominator noise: a single bounce on a
	// domain that's only sent 2 messages would otherwise pause at
	// 50%. Wait until there's enough volume to draw a real signal.
	// Below the gate, reset the gauges to 0 so a previous spike
	// doesn't linger on the dashboard once volume falls off.
	if total < minSends {
		e.metrics.SetDomainBounceRate(domain, 0)
		e.metrics.SetDomainComplaintRate(domain, 0)
		return nil
	}

	bounceRate := float64(bounced) / float64(total)
	e.metrics.SetDomainBounceRate(domain, bounceRate)

	// A single rejected address must not stop a low-volume domain. Keep
	// reporting the actual rate; complaint enforcement remains independent.
	if bounced >= MinHardBouncesForPause && bounceRate >= bounceThreshold {
		// Reason string carries plan + applied threshold so the admin
		// UI can show which tier tripped (chainlink #535 acceptance).
		// Empty plan rendered as "unknown" so the operator immediately
		// sees the misconfigured-row case.
		planLabel := plan
		if planLabel == "" {
			planLabel = "unknown"
		}
		reason := fmt.Sprintf(
			"auto-pause: bounce rate %.1f%% (%d/%d) over %v exceeds %.1f%% threshold (plan=%s)",
			bounceRate*100, bounced, total, e.window, bounceThreshold*100, planLabel,
		)
		if err := e.store.PauseDomain(ctx, domain, reason); err != nil {
			return fmt.Errorf("pause domain: %w", err)
		}
		log.Printf("domain_pause.auto_paused: did=%s plan=%s domain=%s metric=bounce rate=%.4f sent=%d bounced=%d threshold=%.4f reason=%q",
			memberDID, planLabel, domain, bounceRate, total, bounced, bounceThreshold, reason)
		return nil
	}

	// Bounce was clean — now check FBL complaint rate.
	complaints, err := e.store.GetComplaintCountForDomain(ctx, memberDID, domain, since)
	if err != nil {
		return fmt.Errorf("get complaint count: %w", err)
	}
	complaintRate := float64(complaints) / float64(total)
	e.metrics.SetDomainComplaintRate(domain, complaintRate)

	complaintThreshold := e.complaintThresholdForDomain(memberDID, domain)
	if complaintRate >= complaintThreshold {
		reason := fmt.Sprintf(
			"auto-pause: complaint rate %.4f%% (%d/%d) over %v exceeds %.4f%% threshold",
			complaintRate*100, complaints, total, e.window, complaintThreshold*100,
		)
		if err := e.store.PauseDomain(ctx, domain, reason); err != nil {
			return fmt.Errorf("pause domain: %w", err)
		}
		log.Printf("domain_pause.auto_paused: did=%s domain=%s metric=complaint rate=%.6f sent=%d complaints=%d reason=%q",
			memberDID, domain, complaintRate, total, complaints, reason)
		return nil
	}
	return nil
}

// complaintThresholdForDomain returns the complaint-rate threshold
// applicable to (memberDID, domain). When the optional resolver is
// configured AND returns a positive value, that override wins;
// otherwise the evaluator's default threshold is used. Plumbed this
// way so parent chainlink #550 (per-plan warming) can wire in a
// per-member-plan lookup without re-touching the evaluator.
func (e *DomainPauseEvaluator) complaintThresholdForDomain(memberDID, domain string) float64 {
	if e.complaintThresholdFor == nil {
		return e.complaintThreshold
	}
	override := e.complaintThresholdFor(memberDID, domain)
	if override <= 0 {
		return e.complaintThreshold
	}
	return override
}
