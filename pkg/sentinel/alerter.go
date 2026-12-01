// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Alert persistence applies a (member, rule, tier) dedup gate, then hands new
// rows to the durable delivery dispatcher.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// PersistFires writes each rule fire to sentinel_alerts unless an
// active duplicate already exists within the dedup window. Returns the
// number of new rows inserted (callers use this to gate per-tick
// metric increments).
//
// Errors on individual fires are logged and absorbed — one bad
// rule shouldn't gum up the rest. The aggregate error return is
// reserved for transport-level failures (e.g. the store itself is
// unreachable).
func (e *Engine) PersistFires(ctx context.Context, did string, fires []RuleResult, now time.Time) (int, error) {
	if e == nil || e.store == nil || len(fires) == 0 {
		return 0, nil
	}
	dedup := e.cfg.AlertDedupWindow
	if dedup <= 0 {
		dedup = 2 * time.Hour
	}
	inserted := 0
	for _, f := range fires {
		if f.RuleName == "" || f.Tier == "" {
			continue
		}
		dup, err := e.store.HasRecentSentinelAlert(ctx, did, f.RuleName, f.Tier, now, dedup)
		if err != nil {
			log.Printf("sentinel.dedup_check_error: did=%s rule=%s error=%v", did, f.RuleName, err)
			continue
		}
		if dup {
			if e.metrics != nil {
				e.metrics.AlertsDeduped.WithLabelValues(f.RuleName).Inc()
			}
			continue
		}
		metricsJSON, err := json.Marshal(f.Metrics)
		if err != nil {
			log.Printf("sentinel.metrics_marshal_error: did=%s rule=%s error=%v", did, f.RuleName, err)
			metricsJSON = []byte(`{}`)
		}
		row := &relaystore.SentinelAlert{
			MemberDID:   did,
			AlertTier:   f.Tier,
			RuleName:    f.RuleName,
			Summary:     f.Summary,
			MetricsJSON: string(metricsJSON),
			ActionTaken: "logged", // initial alert state; enforcement is a later tier-transition step
			CreatedAt:   now,
		}
		if _, err = e.store.InsertSentinelAlert(ctx, row); err != nil {
			log.Printf("sentinel.alert_insert_error: did=%s rule=%s error=%v", did, f.RuleName, err)
			continue
		}
		inserted++
		if e.metrics != nil {
			e.metrics.AlertsTotal.WithLabelValues(f.Tier, f.RuleName).Inc()
		}
		log.Printf("sentinel.alert.fired: did=%s rule=%s tier=%s summary=%q",
			did, f.RuleName, f.Tier, f.Summary)
		// Kick off webhook delivery in the background so a slow Matrix
		// receiver can't stall the per-profile evaluation loop. The
		// dispatcher's retry pass on the next tick re-attempts if this
		// in-flight POST is still pending — durable queue semantics
		// regardless of which path drives the attempt.
		e.delivery.FireAndForget(ctx, *row)
	}
	return inserted, nil
}

// ResolveAlertsForRules marks active alerts as resolved when their
// corresponding rule stopped firing. Called at rotation for each rule
// that previously fired but is now clean. Used by the dashboard /
// admin endpoint to distinguish "still firing" from "happened earlier".
func (e *Engine) ResolveAlertsForRules(ctx context.Context, did string, rulesNoLongerFiring []string, now time.Time) {
	if e == nil || e.store == nil {
		return
	}
	for _, rule := range rulesNoLongerFiring {
		n, err := e.store.ResolveSentinelAlertsForMember(ctx, did, rule, now)
		if err != nil {
			log.Printf("sentinel.resolve_error: did=%s rule=%s error=%v", did, rule, err)
			continue
		}
		if n > 0 && e.metrics != nil {
			e.metrics.AlertsResolved.WithLabelValues(rule).Add(float64(n))
		}
	}
}

// ErrAlerterNotConfigured is returned by attempts to use the alerter
// when the engine has no store wired. Should never happen in
// production — kept as a guard for tests that build an engine without
// a backing store.
var ErrAlerterNotConfigured = errors.New("sentinel: alerter has no store")
