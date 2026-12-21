// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sentinel implements the relay's autonomous sender behavioural
// anomaly monitor. Inline hooks update per-sender profiles; the tick loop
// evaluates detection rules, persists alerts, dispatches configured alert
// delivery, transitions tiers, rotates windows, and updates EMAs. Autonomous
// member-state effects are separately gated by Config.EnforcementEnabled; see
// enforcer.go for the current action scope. Completed evaluations feed the
// labeler through the authenticated sender-reputation API.
//
// The full design lives in atmosphere-admin at
// atmosphere-mail/decisions/2026-05-19-sentinel-abuse-detection.md.
package sentinel

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/internal/senderpolicy"
	"github.com/comail-atproto/comail-relay/internal/trustsignal"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// Config controls Sentinel's behaviour. Wired from the relay's
// SentinelConfig block in config.json.
type Config struct {
	// Enabled is the master switch. When false the engine is not
	// constructed (Engine pointer is nil) and every hook is a typed
	// no-op — no goroutine, no SQLite writes, zero overhead.
	Enabled bool

	// TickInterval is how often the engine wakes to evaluate profiles
	// (default 60s). Each tick is scheduled with time.After AFTER the
	// previous one returns so overlap is structurally impossible — a
	// slow tick delays the next one rather than letting two run
	// concurrently.
	TickInterval time.Duration

	// TickBudget is the per-tick context deadline (default 45s,
	// must stay < TickInterval). If a tick exceeds budget the engine
	// abandons remaining work and records the timeout to a metric.
	TickBudget time.Duration

	// WindowDuration is the rotation interval per-profile (default
	// 1h). Tests override it to drive rotation without waiting.
	WindowDuration time.Duration

	// EMAAlphaSlow is the smoothing factor for "slow" EMAs (default
	// 0.1) — used for hourly volume, recipient entropy, send-hour
	// entropy. Lower = slower to react.
	EMAAlphaSlow float64

	// EMAAlphaFast is the smoothing factor for "fast" EMAs (default
	// 0.3) — used for bounce and complaint rates. Higher = faster to
	// react to abuse signals.
	EMAAlphaFast float64

	// Detection knobs. All optional with sensible defaults.

	// Thresholds carries the per-rule severity cutoffs. Defaults to
	// DefaultThresholds() when the struct is the zero value.
	Thresholds Thresholds

	// MinSendsForDetection is the per-window send floor below which
	// most rules skip evaluation (default 10). Prevents low-volume
	// senders from flapping into yellow on a single bad message.
	MinSendsForDetection int64

	// MinWindowsForEmaRules is the maturity gate — number of completed
	// windows with sends a profile needs before EMA-relative rules can fire
	// (default 48 active windows; idle time does not count).
	MinWindowsForEmaRules int64

	// AlertDedupWindow is the per-(member, rule, tier) suppression
	// interval (default 2h).
	AlertDedupWindow time.Duration

	// YellowAutoResolveWindows / OrangeAutoResolveWindows — consecutive
	// clean (non-empty, no-fire) completed windows before auto-stepping
	// a sender down one tier. Defaults 2 / 4 per the doc. Red
	// de-escalation is operator-only.
	YellowAutoResolveWindows int64
	OrangeAutoResolveWindows int64

	// ListWashingLookback is the window the list_washing rule scans
	// for unique-recipient bounce ratios (default 24h).
	ListWashingLookback time.Duration

	// ListWashingMinUnique is the floor below which list_washing
	// never fires (default 10).
	ListWashingMinUnique int64

	// Alert-delivery knobs. Empty AlertWebhookURL disables
	// webhook delivery — alerts still land in sentinel_alerts and are
	// browsable via the admin endpoint, they just don't egress.

	// AlertWebhookURL is the Matrix bridge / bot endpoint receiving
	// sentinel webhook events. Empty disables outbound delivery.
	AlertWebhookURL string

	// AlertMentionUser is the MXID @-mentioned on red tier alerts.
	// Empty means red alerts still post but without an inline ping —
	// receivers can still notify via their own room config.
	AlertMentionUser string

	// AlertNtfyURL and AlertNtfyToken select Comail's authenticated,
	// deployment-local operator paging channel. When both are set this sender
	// takes precedence over the generic webhook. The token is supplied from
	// the process environment and never serialized into relay config.
	AlertNtfyURL   string
	AlertNtfyToken string

	// AlertMaxAttempts is the per-alert delivery ceiling. Default 3
	// per the decision doc § Alerting. After this many failed posts
	// the row is marked delivery_failed.
	AlertMaxAttempts int64

	// ReviewBaseURL is the admin-portal base URL (e.g.
	// "https://admin.example.com") used to build /ui/member/{did}
	// deep links in sentinel webhook payloads. Empty disables link
	// generation — alerts still deliver but without a clickable link.
	ReviewBaseURL string

	// EnforcementEnabled is the member-state master kill-switch. When false
	// (the default) the engine still
	// evaluates rules, persists alerts, and transitions tiers — but
	// the member-state action (suspending on red) is skipped. Lets
	// us soak the alert pipeline before the action stops mail.
	EnforcementEnabled bool
}

// DefaultConfig returns the production defaults documented in the
// decision file.
func DefaultConfig() Config {
	return Config{
		Enabled:                  true,
		TickInterval:             60 * time.Second,
		TickBudget:               45 * time.Second,
		WindowDuration:           time.Hour,
		EMAAlphaSlow:             0.1,
		EMAAlphaFast:             0.3,
		Thresholds:               DefaultThresholds(),
		MinSendsForDetection:     10,
		MinWindowsForEmaRules:    48,
		AlertDedupWindow:         2 * time.Hour,
		YellowAutoResolveWindows: 2,
		OrangeAutoResolveWindows: 4,
		ListWashingLookback:      24 * time.Hour,
		ListWashingMinUnique:     10,
		AlertMaxAttempts:         3,
	}
}

// withDefaults fills zero-valued fields from DefaultConfig so callers
// can pass a partially-populated struct (or one parsed from JSON with
// some fields omitted) without losing required defaults.
func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.TickInterval <= 0 {
		c.TickInterval = d.TickInterval
	}
	if c.TickBudget <= 0 {
		c.TickBudget = d.TickBudget
	}
	if c.TickBudget >= c.TickInterval {
		c.TickBudget = c.TickInterval - time.Second
	}
	if c.WindowDuration <= 0 {
		c.WindowDuration = d.WindowDuration
	}
	if c.EMAAlphaSlow <= 0 || c.EMAAlphaSlow > 1 {
		c.EMAAlphaSlow = d.EMAAlphaSlow
	}
	if c.EMAAlphaFast <= 0 || c.EMAAlphaFast > 1 {
		c.EMAAlphaFast = d.EMAAlphaFast
	}
	c.Thresholds = mergeThresholds(c.Thresholds, d.Thresholds)
	if c.MinSendsForDetection <= 0 {
		c.MinSendsForDetection = d.MinSendsForDetection
	}
	if c.MinWindowsForEmaRules <= 0 {
		c.MinWindowsForEmaRules = d.MinWindowsForEmaRules
	}
	if c.AlertDedupWindow <= 0 {
		c.AlertDedupWindow = d.AlertDedupWindow
	}
	if c.YellowAutoResolveWindows <= 0 {
		c.YellowAutoResolveWindows = d.YellowAutoResolveWindows
	}
	if c.OrangeAutoResolveWindows <= 0 {
		c.OrangeAutoResolveWindows = d.OrangeAutoResolveWindows
	}
	if c.ListWashingLookback <= 0 {
		c.ListWashingLookback = d.ListWashingLookback
	}
	if c.ListWashingMinUnique <= 0 {
		c.ListWashingMinUnique = d.ListWashingMinUnique
	}
	if c.AlertMaxAttempts <= 0 {
		c.AlertMaxAttempts = d.AlertMaxAttempts
	}
	return c
}

// Engine is the Sentinel runtime. Constructed by the relay at startup
// when Config.Enabled is true; nil otherwise. Methods on *Engine are
// safe to call on a nil receiver — every hook short-circuits to a
// no-op so call sites don't need nil guards.
type Engine struct {
	store              *relaystore.Store
	cfg                Config
	metrics            *Metrics
	now                func() time.Time
	enforcementEnabled bool

	// delivery owns the Matrix webhook retry queue. Always non-nil
	// (so PersistFires + runTick can call into it without guarding)
	// but the underlying sender may be nil when AlertWebhookURL is
	// unset — the dispatcher early-exits in that case.
	delivery *Dispatcher

	enabled atomic.Bool
	trustMu sync.RWMutex
	trust   map[string]trustsignal.Signal

	// stop signals the tick loop to exit. Closed by Stop(); the loop
	// drains the in-flight tick (bounded by TickBudget) before
	// returning.
	stop chan struct{}
	// done is closed after the tick loop returns; Stop() waits on it
	// to make shutdown ordering deterministic.
	done chan struct{}

	// runOnce guards against double-Start by reusing the stop channel.
	runOnce sync.Once
}

// New returns an engine ready to start. When Sentinel is enabled,
// initial baseline checks must succeed within five seconds. Production
// supplies registered metrics. Tests can pass nil.
//
// The dispatcher prefers ntfy when its URL and token are configured.
// Otherwise it uses a configured Matrix webhook. Its guarded HTTP
// client restricts delivery to permitted targets. With neither sender
// configured, alerts stay in storage for the operator UI.
func New(store *relaystore.Store, cfg Config, metrics *Metrics) *Engine {
	cfg = cfg.withDefaults()
	if cfg.Enabled {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ready, err := store.SentinelBaselinesReady(ctx)
		cancel()
		if err != nil || !ready {
			slog.Error("sentinel.baseline_recovery_failed", "err", err,
				"action", "Sentinel disabled; mail service retains existing non-Sentinel protections; repair recovery and restart")
			return nil
		}
	}
	e := &Engine{
		store:              store,
		cfg:                cfg,
		metrics:            metrics,
		now:                func() time.Time { return time.Now().UTC() },
		stop:               make(chan struct{}),
		done:               make(chan struct{}),
		enforcementEnabled: cfg.EnforcementEnabled,
	}
	e.enabled.Store(cfg.Enabled)
	var sender alertSender
	if cfg.AlertNtfyURL != "" && cfg.AlertNtfyToken != "" {
		sender = NewNtfySender(cfg.AlertNtfyURL, cfg.AlertNtfyToken, ssrfguard.NewClient(10*time.Second), cfg.ReviewBaseURL)
	} else if cfg.AlertWebhookURL != "" {
		sender = NewWebhookSender(cfg.AlertWebhookURL, cfg.AlertMentionUser, ssrfguard.NewClient(10*time.Second), cfg.ReviewBaseURL)
	}
	e.delivery = NewDispatcher(store, sender, cfg.AlertMaxAttempts, metrics)
	return e
}

// SetClock is a test seam — replaces the engine's time source. Never
// called from production code.
func (e *Engine) SetClock(now func() time.Time) {
	if e == nil {
		return
	}
	e.now = now
}

// Start launches the tick loop in a goroutine. Returns immediately. The
// caller is expected to wrap this in relay.GoSafe so panics are
// recovered into the relay's goroutine-crash counter.
//
// Calling Start more than once is a no-op (sync.Once guard).
func (e *Engine) Start(ctx context.Context) {
	if e == nil || !e.enabled.Load() {
		return
	}
	e.runOnce.Do(func() {
		go e.runLoop(ctx)
	})
}

// Stop signals the tick loop to exit and waits for it to drain. Safe
// to call multiple times; safe to call on a nil receiver.
func (e *Engine) Stop() {
	if e == nil {
		return
	}
	select {
	case <-e.stop:
		// already stopped
	default:
		close(e.stop)
	}
	<-e.done
}

// Enabled reports whether the engine's hooks should do any work. Used
// by the admin inspection endpoint to render "disabled" cleanly.
func (e *Engine) Enabled() bool {
	if e == nil {
		return false
	}
	return e.enabled.Load()
}

// EnforcementEnabled reports whether this engine can take enforcement actions.
// Callers must not defer their own protection to a disabled engine.
func (e *Engine) EnforcementEnabled() bool {
	return e.Enabled() && e.enforcementEnabled
}

// Metrics exposes the engine's Prometheus surface for callers that
// need to update gauges from outside the tick loop — currently the
// admin override-write path, which refreshes
// sentinel_overrides_active eagerly. Nil receiver / nil metrics
// returns nil; callers must guard before dereferencing.
func (e *Engine) Metrics() *Metrics {
	if e == nil {
		return nil
	}
	return e.metrics
}

// runLoop is the tick scheduler. Uses time.After scheduled AFTER each
// tick completes so a slow tick can't overlap with the next one — the
// circuit breaker is structural, not a semaphore.
func (e *Engine) runLoop(ctx context.Context) {
	defer close(e.done)
	log.Printf("sentinel.started: interval=%s budget=%s window=%s",
		e.cfg.TickInterval, e.cfg.TickBudget, e.cfg.WindowDuration)
	for {
		select {
		case <-ctx.Done():
			log.Printf("sentinel.stopped: ctx done")
			return
		case <-e.stop:
			log.Printf("sentinel.stopped: stop signal")
			return
		default:
		}

		tickStart := e.now()
		tickCtx, cancel := context.WithTimeout(ctx, e.cfg.TickBudget)
		e.runTick(tickCtx)
		cancel()
		duration := e.now().Sub(tickStart)
		if e.metrics != nil {
			e.metrics.TickDuration.Observe(duration.Seconds())
		}
		if duration > e.cfg.TickInterval/2 {
			log.Printf("sentinel.tick_slow: duration=%s interval=%s (>50%% of budget)",
				duration, e.cfg.TickInterval)
		}

		// Schedule next tick AFTER this one completes so overlap is
		// structurally impossible. Bail out promptly if shutdown is
		// requested during the sleep.
		select {
		case <-ctx.Done():
			return
		case <-e.stop:
			return
		case <-time.After(e.cfg.TickInterval):
		}
	}
}

// runTick is one pass of the engine. Flow per profile:
//
//  1. Build a RuleContext (load overrides, hourly baseline, list-washing
//     aggregates).
//  2. Evaluate all rules; persist fires with dedup.
//  3. If the profile's window has elapsed: rotate (update EMAs from the
//     just-completed window, update per-hour baseline, decide
//     clean_windows, allow tier de-escalation).
//  4. Otherwise: handle mid-window escalation only.
//
// Errors on individual profiles are absorbed and logged so one bad
// row doesn't block the rest of the tick. The tick-level context
// deadline still applies — once it fires we abandon remaining profiles
// and record the timeout.
func (e *Engine) runTick(ctx context.Context) {
	signals := make(map[string]trustsignal.Signal)
	defer func() {
		e.trustMu.Lock()
		e.trust = signals
		e.trustMu.Unlock()
	}()

	// Drain the pending-delivery queue first so a brief Matrix outage
	// doesn't accumulate undelivered alerts indefinitely. Cheap when
	// the queue is empty (one indexed scan against a partial index).
	// Stays inside the tick budget so a slow receiver can't starve
	// the per-profile evaluation pass.
	e.delivery.RetryPass(ctx)

	profiles, err := e.store.ListSentinelProfiles(ctx)
	if err != nil {
		log.Printf("sentinel.list_error: %v", err)
		if e.metrics != nil {
			e.metrics.TickErrors.WithLabelValues("list").Inc()
		}
		return
	}
	now := e.now()
	rotated := 0
	for i := range profiles {
		select {
		case <-ctx.Done():
			if e.metrics != nil {
				e.metrics.TickTimeouts.Inc()
			}
			log.Printf("sentinel.tick_timeout: rotated=%d remaining=%d", rotated, len(profiles)-i)
			return
		default:
		}
		p := profiles[i]
		didRotate, err := e.evaluateAndMaybeRotate(ctx, p, now)
		if err != nil {
			log.Printf("sentinel.tick_profile_error: did=%s error=%v", p.MemberDID, err)
			if e.metrics != nil {
				e.metrics.TickErrors.WithLabelValues("evaluate").Inc()
			}
			continue
		}
		if didRotate {
			rotated++
		}
		signal, err := e.evaluatedTrust(ctx, p.MemberDID, now)
		if err != nil {
			if e.metrics != nil {
				e.metrics.TickErrors.WithLabelValues("trust").Inc()
			}
			continue
		}
		signals[p.MemberDID] = signal
	}
	if e.metrics != nil {
		e.metrics.WindowsRotated.Add(float64(rotated))
		updateTierGauge(e.metrics, profiles)
		// Refresh the per-type active-override gauge each tick so the
		// metric reflects expirations even when no operator has written
		// a new override. The POST handler also calls this eagerly
		// after each write so the dashboard sees the change without
		// waiting for the next tick.
		if err := RefreshOverridesGauge(ctx, e.metrics, e.store, now); err != nil {
			log.Printf("sentinel.overrides_gauge_error: %v", err)
		}
	}
}

// evaluateAndMaybeRotate is the per-profile inner loop. Returns whether
// a rotation occurred (for the tick-level counter) and any unrecoverable
// error (logged once at tick-level).
func (e *Engine) evaluateAndMaybeRotate(ctx context.Context, p relaystore.SentinelProfile, now time.Time) (bool, error) {
	rc, err := e.buildRuleContext(ctx, p, now)
	if err != nil {
		return false, fmt.Errorf("build rule context: %w", err)
	}
	fires := EvaluateAll(rc)
	for _, f := range fires {
		if e.metrics != nil {
			e.metrics.RuleFires.WithLabelValues(f.RuleName, f.Tier).Inc()
		}
	}
	if _, err := e.PersistFires(ctx, p.MemberDID, fires, now); err != nil {
		return false, fmt.Errorf("persist fires: %w", err)
	}
	fires = slices.DeleteFunc(fires, func(f RuleResult) bool {
		return f.RuleName == relaystore.SentinelRuleTransactionalBypass
	})

	atRotation := shouldRotate(p, now, e.cfg.WindowDuration)
	if !atRotation {
		// Mid-window: only escalation is allowed.
		decision := DecideTransition(p, fires, false, false,
			e.cfg.YellowAutoResolveWindows, e.cfg.OrangeAutoResolveWindows)
		if decision.NewTier != p.Tier {
			if err := e.applyTierChange(ctx, p, decision, fires, now); err != nil {
				return false, err
			}
		} else if decision.ResetCleanWindows && p.CleanWindows > 0 {
			if err := e.store.UpdateSentinelTier(ctx, p.MemberDID, p.Tier, 0, now); err != nil {
				return false, fmt.Errorf("reset clean_windows: %w", err)
			}
		}
		return false, nil
	}

	// Rotation path — recompute EMAs and decide clean_windows /
	// de-escalation. Whether the just-completed window was clean
	// depends on tier alerts already persisted in the window:
	// a rule may have fired earlier in the window and stopped.
	windowAlertCount, err := e.store.CountActiveSentinelTierAlertsSince(ctx, p.MemberDID, p.WindowStart)
	if err != nil {
		return false, fmt.Errorf("count window alerts: %w", err)
	}
	if err := e.rotate(ctx, p, now, fires, windowAlertCount); err != nil {
		return false, fmt.Errorf("rotate: %w", err)
	}
	return true, nil
}

// applyTierChange persists a tier transition (escalation or de-escalation),
// bumps the tier-transition metric, and runs
// the enforcer to translate red transitions into a member-state effect.
// Always resets clean_windows on escalation; de-escalation also resets
// so the next streak starts fresh.
//
// The `fires` slice carries the rule fires from this tick — the
// enforcer picks the first red fire's rule name as the suspend_reason
// tag so /unblock can attribute the false positive (if any) back to a
// specific rule.
func (e *Engine) applyTierChange(ctx context.Context, p relaystore.SentinelProfile, d TransitionDecision, fires []RuleResult, now time.Time) error {
	if err := e.store.UpdateSentinelTier(ctx, p.MemberDID, d.NewTier, 0, now); err != nil {
		return fmt.Errorf("update tier: %w", err)
	}
	prior := p.Tier
	if prior == "" {
		prior = TierGreen
	}
	log.Printf("sentinel.tier_change: did=%s from=%s to=%s escalation=%t deescalation=%t",
		p.MemberDID, prior, d.NewTier, tierRank(d.NewTier) > tierRank(prior), tierRank(d.NewTier) < tierRank(prior))
	if e.metrics != nil {
		e.metrics.TierTransitions.WithLabelValues(prior, d.NewTier).Inc()
	}

	// Enforcement is always invoked so the
	// disabled path still logs the (skipped) decision — operators can
	// see exactly what the engine WOULD have done before flipping the
	// flag. The triggering rule is the first fire at the new tier; if
	// the transition is a de-escalation (no fires at the new tier) the
	// rule name is empty and the enforcer still produces a valid
	// "sentinel:" prefix on the (skipped) reason.
	triggeringRule := firstRuleAtTier(fires, d.NewTier)
	action, err := ApplyEnforcement(ctx, e.store, p.MemberDID,
		prior, d.NewTier, triggeringRule, e.enforcementEnabled)
	if err != nil {
		// Don't fail the tick — the tier change is already persisted;
		// surface the enforce error so the operator sees it. The next
		// tick will see the new tier and try again if needed.
		log.Printf("sentinel.enforce.error: did=%s old=%s new=%s rule=%s error=%v",
			p.MemberDID, prior, d.NewTier, triggeringRule, err)
		if e.metrics != nil {
			e.metrics.Enforcements.WithLabelValues("error").Inc()
		}
		return nil
	}
	log.Printf("sentinel.enforce.action: did=%s old=%s new=%s rule=%s action=%s",
		p.MemberDID, prior, d.NewTier, triggeringRule, action)
	if e.metrics != nil {
		e.metrics.Enforcements.WithLabelValues(action).Inc()
	}
	return nil
}

// firstRuleAtTier returns the rule name of the first fire whose tier
// matches the given tier, or "" when no fire matches. Used by
// applyTierChange to label the enforcement decision with the rule that
// drove the transition.
func firstRuleAtTier(fires []RuleResult, tier string) string {
	for _, f := range fires {
		if f.Tier == tier {
			return f.RuleName
		}
	}
	return ""
}

// shouldRotate reports whether a profile's window has elapsed its
// configured duration. Brand-new profiles (window_start near now) skip
// rotation until at least one full window has passed.
func shouldRotate(p relaystore.SentinelProfile, now time.Time, window time.Duration) bool {
	if p.WindowStart.IsZero() {
		return false
	}
	return now.Sub(p.WindowStart) >= window
}

// buildRuleContext gathers the per-tick inputs for rule evaluation:
// active overrides (applied as a multiplier), the per-hour baseline for
// the current hour, and the list-washing aggregates over the configured
// lookback. Member age is computed from the relay's member row.
func (e *Engine) buildRuleContext(ctx context.Context, p relaystore.SentinelProfile, now time.Time) (RuleContext, error) {
	rc := RuleContext{
		Profile:               p,
		Now:                   now,
		Thresholds:            e.cfg.Thresholds,
		MinWindowsForEmaRules: e.cfg.MinWindowsForEmaRules,
		MinSendsForDetection:  e.cfg.MinSendsForDetection,
		ListWashingMinUnique:  e.cfg.ListWashingMinUnique,
		ThresholdMult:         1.0,
	}

	// Missing rule inputs cannot certify a clean evaluation.
	member, err := e.store.GetMember(ctx, p.MemberDID)
	if err != nil {
		return rc, fmt.Errorf("get member: %w", err)
	}
	if member == nil {
		first, err := e.store.InboxDeliverySenderAge(ctx, p.MemberDID)
		if err != nil || first.IsZero() {
			return rc, fmt.Errorf("missing member age")
		}
		rc.MemberAge = now.Sub(first)
	} else {
		if member.CreatedAt.IsZero() {
			return rc, fmt.Errorf("missing member age")
		}
		rc.MemberAge = now.Sub(member.CreatedAt)
	}
	if member != nil && member.AccountClass == relaystore.AccountClassEnterprise {
		rc.ApprovedHourlyLimit, _ = senderpolicy.AccountLimits(member.FoundingMember, member.HourlyLimit, member.DailyLimit)
	}

	// Active overrides — multiplicative threshold scaling, or allowlist.
	overrides, err := e.store.GetActiveSentinelOverrides(ctx, p.MemberDID, now)
	if err != nil {
		return rc, fmt.Errorf("get overrides: %w", err)
	}
	for _, o := range overrides {
		if o.OverrideType == "allowlist" {
			rc.Allowlisted = true
		}
		if o.ThresholdMult > 0 {
			rc.ThresholdMult *= o.ThresholdMult
		}
	}

	// Per-hour baseline for the current hour-of-day (off_hours_burst).
	hour := now.UTC().Hour()
	baseline, err := e.store.GetSentinelHourlyBaseline(ctx, p.MemberDID, hour)
	if err != nil {
		return rc, fmt.Errorf("get hourly baseline: %w", err)
	}
	if baseline != nil {
		rc.HourlyBaseline = baseline
		rc.BaselineHasObservation = baseline.Observations > 0
	}

	// list_washing aggregates over the lookback window.
	stats, err := e.store.ListSentinelRecipientAttemptStats(ctx, p.MemberDID, now.Add(-e.cfg.ListWashingLookback))
	if err != nil {
		return rc, fmt.Errorf("get recipient attempt stats: %w", err)
	}
	rc.ListWashingUniqueAttempts = stats.UniqueAttempted
	rc.ListWashingUniqueBounces = stats.UniqueBounced

	// Live recipient-domain entropy for the in-progress window. The
	// recipient_concentration rule compares this against the smoothed
	// EMA baseline. Cheap — one indexed query.
	domains, err := e.store.ListSentinelWindowRecipientDomains(ctx, p.MemberDID)
	if err != nil {
		return rc, fmt.Errorf("get recipient domains: %w", err)
	}
	rc.CurrentRecipientEntropy = shannonEntropy(recipientDomainCounts(domains))

	return rc, nil
}

// rotate computes the post-window EMAs and persists them. The fast/slow
// alpha split matches the spec: volume and entropy use the slow alpha
// (smoother baselines), bounce and complaint rates use the fast alpha
// (faster reaction to abuse).
//
// Rotation also:
//   - Compute window recipient-domain entropy (Shannon) before pruning.
//   - Update the per-hour baseline (sentinel_hourly_baselines) for the
//     hour the just-completed window covered.
//   - Compute send-hour entropy from the updated long-lived baselines.
//   - Decide clean_windows: increment when the window had sends AND
//     zero active alerts were created during it; otherwise reset.
//   - Decide tier transition (de-escalation allowed at rotation).
func (e *Engine) rotate(ctx context.Context, p relaystore.SentinelProfile, now time.Time, fires []RuleResult, windowActiveAlerts int64) error {
	hadSends := p.WindowSends > 0
	newEMAs := currentEMAs(p)
	completedWindows := p.CompletedWindows

	// An empty window is missing behavioral data, not an observation of
	// zero legitimate traffic. Rotating it still resets counters and moves
	// the window boundary, but it must not decay learned baselines or make
	// an inactive sender appear statistically mature.
	if hadSends {
		// 1. Recipient-domain entropy from the just-completed window.
		domainCounts, err := e.store.ListSentinelWindowRecipientDomains(ctx, p.MemberDID)
		if err != nil {
			log.Printf("sentinel.rotate.list_domains_error: did=%s error=%v", p.MemberDID, err)
			domainCounts = nil
		}
		windowRecipEntropy := shannonEntropy(recipientDomainCounts(domainCounts))

		// 2. Update the baseline for an hour in which the sender was active.
		hour := p.WindowStart.UTC().Hour()
		priorBaseline, _ := e.store.GetSentinelHourlyBaseline(ctx, p.MemberDID, hour)
		var prior float64
		if priorBaseline != nil {
			prior = priorBaseline.EMAVolume
		}
		newHourEMA := ema(e.cfg.EMAAlphaSlow, prior, float64(p.WindowSends))
		if err := e.store.UpdateSentinelHourlyBaseline(ctx, p.MemberDID, hour, newHourEMA); err != nil {
			log.Printf("sentinel.rotate.update_hourly_baseline_error: did=%s hour=%d error=%v", p.MemberDID, hour, err)
		}

		// 3. Send-hour entropy from the updated long-lived baselines.
		baselines, _ := e.store.ListSentinelHourlyBaselines(ctx, p.MemberDID)
		hourlyEMAs := make([]float64, 0, len(baselines))
		for _, b := range baselines {
			hourlyEMAs = append(hourlyEMAs, b.EMAVolume)
		}
		windowHourEntropy := shannonEntropy(hourlyEMAs)

		// 4. Fold the observed behavior into the smoothed baselines.
		observation := observeWindow(p)
		observation.RecipientEntropy = windowRecipEntropy
		observation.SendHourEntropy = windowHourEntropy
		newEMAs = updateEMAs(currentEMAs(p), observation, e.cfg.EMAAlphaSlow, e.cfg.EMAAlphaFast)
		completedWindows++
	}

	// 5. Decide clean_windows + tier transition.
	noWindowAlerts := windowActiveAlerts == 0
	cleanWindowEligible := hadSends && noWindowAlerts && len(fires) == 0
	decision := DecideTransition(p, fires, true, hadSends,
		e.cfg.YellowAutoResolveWindows, e.cfg.OrangeAutoResolveWindows)
	var newClean int64
	if cleanWindowEligible {
		newClean = p.CleanWindows + 1
	}
	// Persist tier transition first so the rotation update's
	// clean_windows value lines up with the post-transition tier.
	if decision.NewTier != p.Tier {
		if err := e.applyTierChange(ctx, p, decision, fires, now); err != nil {
			return err
		}
		// Fresh tier starts with zero clean windows.
		newClean = 0
		// Best-effort cleanup of alerts tied to the recovered tier.
		if decision.NewTier == TierGreen {
			if n, err := e.store.ResolveActiveSentinelTierAlerts(ctx, p.MemberDID, now); err != nil {
				log.Printf("sentinel.rotate.resolve_alerts_error: did=%s error=%v", p.MemberDID, err)
			} else if n > 0 && e.metrics != nil {
				e.metrics.AlertsResolved.WithLabelValues("auto_green").Add(float64(n))
			}
		}
	}

	// 6. Persist the rotated profile (EMAs updated, the snapshot's
	//    send/bounce/complaint counts subtracted so events recorded
	//    since the snapshot carry into the new window, fingerprints +
	//    recipient-domain rows pruned).
	if err := e.store.RotateSentinelWindow(ctx, relaystore.RotatedSentinelWindow{
		MemberDID:                   p.MemberDID,
		EMAHourlyVolume:             newEMAs.HourlyVolume,
		EMABounceRate:               newEMAs.BounceRate,
		EMAComplaintRate:            newEMAs.ComplaintRate,
		EMARecipientEntropy:         newEMAs.RecipientEntropy,
		EMASendHourEntropy:          newEMAs.SendHourEntropy,
		NewWindowStart:              now,
		CompletedWindows:            completedWindows,
		CleanWindows:                newClean,
		UpdatedAt:                   now,
		ObservedSends:               p.WindowSends,
		ObservedBounces:             p.WindowBounces,
		ObservedComplaints:          p.WindowComplaints,
		ObservedSuppressionBypasses: p.WindowSuppressionBypasses,
	}); err != nil {
		return err
	}
	return nil
}

// updateTierGauge refreshes the per-tier population gauge from the
// last profile-list result, including explicit zeroes for empty tiers.
func updateTierGauge(m *Metrics, profiles []relaystore.SentinelProfile) {
	counts := map[string]float64{"green": 0, "yellow": 0, "orange": 0, "red": 0}
	for _, p := range profiles {
		counts[p.Tier]++
	}
	for tier, n := range counts {
		m.ProfilesTotal.WithLabelValues(tier).Set(n)
	}
}

// RefreshOverridesGauge syncs the sentinel_overrides_active gauge to
// the live row counts in sentinel_overrides. Exposed (vs the lowercase
// updateTierGauge) because the admin handler calls it eagerly
// after every override write to keep dashboards within one round-trip
// of the operator's action. Nil metrics or nil store → no-op.
//
// Always sets every known override_type label, including types with
// zero rows, so a recently-decayed override doesn't leave a stale
// non-zero gauge.
func RefreshOverridesGauge(ctx context.Context, m *Metrics, store *relaystore.Store, now time.Time) error {
	if m == nil || store == nil {
		return nil
	}
	counts, err := store.CountActiveSentinelOverridesByType(ctx, now)
	if err != nil {
		return err
	}
	// Seed the two known types to zero so the gauge resets on decay.
	seed := map[string]int64{
		relaystore.SentinelOverrideAllowlist:     0,
		relaystore.SentinelOverrideThresholdMult: 0,
	}
	for t, n := range counts {
		seed[t] = n
	}
	for t, n := range seed {
		m.OverridesActive.WithLabelValues(t).Set(float64(n))
	}
	return nil
}
