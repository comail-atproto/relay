// SPDX-License-Identifier: AGPL-3.0-or-later

// DMARCAlerter evaluates each freshly-ingested DMARC aggregate report
// against relay-attributed per-domain pass-rate thresholds, emits Osprey events on
// breach, and dispatches operator notifications via the existing notify
// sender. Follows the BounceProcessor pattern: stateless, called inline
// from the inbound handler, fail-soft (errors log only, never block
// SMTP).
//
// The alerter does NOT loop over every domain — it relies on the
// inbound DMARC handler having just persisted a report, so the only
// domain whose pass rate could have changed is the one named in
// report.PolicyPublished.Domain. That keeps the work O(1) per report
// and avoids a periodic scanner.

package relay

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// DMARCAlertSeverity is the alert severity level emitted by the alerter.
type DMARCAlertSeverity string

const (
	// DMARCAlertNone is the zero value — no alert fires.
	DMARCAlertNone DMARCAlertSeverity = ""
	// DMARCAlertWarning fires when fail rate is in [warning, critical).
	DMARCAlertWarning DMARCAlertSeverity = "warning"
	// DMARCAlertCritical fires when fail rate is >= critical threshold.
	DMARCAlertCritical DMARCAlertSeverity = "critical"
)

// DMARCAlertConfig controls the alerter thresholds. Zero-value config is
// usable: the defaults below match the spec in chainlink #740.
type DMARCAlertConfig struct {
	// WarningFailRate above which a warning fires. Default 0.10 (10%).
	WarningFailRate float64
	// CriticalFailRate above which a critical fires. Default 0.25 (25%).
	CriticalFailRate float64
	// MinRecordCount below which no alert fires (insufficient sample).
	// Default 50.
	MinRecordCount int64
	// WindowHours over which to compute the pass rate. Default 168 (7 days).
	WindowHours int
}

// DefaultDMARCAlertConfig returns the spec defaults (10% warn, 25%
// critical, 50-record minimum, 7-day window). Provided as a convenience
// constructor so call sites read symmetrically with DefaultBounceConfig.
func DefaultDMARCAlertConfig() DMARCAlertConfig {
	return DMARCAlertConfig{}.withDefaults()
}

func (c DMARCAlertConfig) withDefaults() DMARCAlertConfig {
	if c.WarningFailRate <= 0 {
		c.WarningFailRate = 0.10
	}
	if c.CriticalFailRate <= 0 {
		c.CriticalFailRate = 0.25
	}
	if c.MinRecordCount <= 0 {
		c.MinRecordCount = 50
	}
	if c.WindowHours <= 0 {
		c.WindowHours = 168
	}
	return c
}

// DMARCNotifier abstracts the operator-notification dispatch (Slack/
// Matrix/ntfy/etc). The concrete wiring in cmd/relay adapts
// notify.Sender to this interface — see NewDMARCNotifierFromSender.
// nil is treated as "notifications disabled" by the alerter.
type DMARCNotifier interface {
	Notify(ctx context.Context, severity DMARCAlertSeverity, domain, msg string) error
}

// dmarcEventEmitter is the slice of osprey.Emitter the alerter uses.
// Pulled into an interface so tests can capture events without a Kafka
// broker — *osprey.Emitter satisfies it via its Emit method.
type dmarcEventEmitter interface {
	Emit(ctx context.Context, data osprey.EventData)
}

// dmarcAlerterStore is the slice of *relaystore.Store the alerter
// actually uses. Pulled into an interface for testability. The did arg
// mirrors the relaystore method's AccountStore-parity signature; the alerter
// is domain-scoped and passes "" (DMARC reports are not member-scoped here).
type dmarcAlerterStore interface {
	DMARCPassRateByDomain(ctx context.Context, did, domain string, since time.Time) (relaystore.DMARCPassRate, error)
}

// DMARCAlerter evaluates DMARC pass rates after each report ingestion.
type DMARCAlerter struct {
	store    dmarcAlerterStore
	emitter  dmarcEventEmitter
	notifier DMARCNotifier
	cfg      DMARCAlertConfig
}

// NewDMARCAlerter constructs an alerter. notifier may be nil — alerts
// then only emit Osprey events. emitter may also be nil, in which case
// the alerter only fires the notifier (useful for staging configs that
// have Osprey disabled).
func NewDMARCAlerter(store dmarcAlerterStore, emitter dmarcEventEmitter, notifier DMARCNotifier, cfg DMARCAlertConfig) *DMARCAlerter {
	return &DMARCAlerter{
		store:    store,
		emitter:  emitter,
		notifier: notifier,
		cfg:      cfg.withDefaults(),
	}
}

// SetNotifier installs (or replaces) the operator notifier. Callers wire
// this from cmd/relay/admin.go once notify.Sender is constructed —
// setupInboundServer runs before the sender exists, so the alerter
// starts with a nil notifier and gets the live one after admin setup.
// Safe to call with nil to disable notifications without rebuilding the
// alerter.
func (a *DMARCAlerter) SetNotifier(n DMARCNotifier) {
	if a == nil {
		return
	}
	a.notifier = n
}

// EvaluateReport is called once per successfully-ingested DMARC report.
// It is fail-soft: any error is logged but does not propagate (the
// caller already persisted the report and acked the SMTP delivery).
//
// Nil receiver / nil report / empty policy domain are all short-
// circuited as no-ops so the inbound handler can call this
// unconditionally without guarding.
func (a *DMARCAlerter) EvaluateReport(ctx context.Context, report *dmarc.AggregateReport) {
	if a == nil || report == nil {
		return
	}
	domain := report.PolicyPublished.Domain
	if domain == "" {
		return
	}

	since := time.Now().UTC().Add(-time.Duration(a.cfg.WindowHours) * time.Hour)
	rate, err := a.store.DMARCPassRateByDomain(ctx, "", domain, since)
	if err != nil {
		log.Printf("dmarc_alerter.lookup_error: domain=%s error=%v", domain, err)
		return
	}
	if rate.TotalCount < a.cfg.MinRecordCount {
		// Insufficient signal — a 100%-fail domain with only 3 records
		// is almost always a misconfigured test sender, not a
		// reputation event worth paging on.
		return
	}

	failRate := 1.0 - rate.PassRate
	var severity DMARCAlertSeverity
	switch {
	case failRate >= a.cfg.CriticalFailRate:
		severity = DMARCAlertCritical
	case failRate >= a.cfg.WarningFailRate:
		severity = DMARCAlertWarning
	default:
		return // healthy
	}

	msg := fmt.Sprintf("Comail relay DMARC fail rate %.1f%% over %d messages (window %dh, threshold %s)",
		failRate*100, rate.TotalCount, a.cfg.WindowHours, severity)

	evType := osprey.EventDMARCWarningAlert
	if severity == DMARCAlertCritical {
		evType = osprey.EventDMARCFailureAlert
	}

	if a.emitter != nil {
		// Total record count fits the existing dmarc_record_count
		// field on EventData — sized as int in the schema. Defensive
		// cast in case TotalCount ever exceeds MaxInt32 on 32-bit
		// platforms (vanishingly unlikely but cheap to guard).
		recordCount := rate.TotalCount
		if recordCount > int64(int(^uint(0)>>1)) {
			recordCount = int64(int(^uint(0) >> 1))
		}
		a.emitter.Emit(ctx, osprey.EventData{
			EventType:         evType,
			SenderDomain:      domain,
			DMARCReportDomain: domain,
			DMARCRecordCount:  int(recordCount),
			DMARCFailRate:     failRate,
			Severity:          string(severity),
			Reason:            msg,
		})
	}

	log.Printf("dmarc_alerter.alert: domain=%s severity=%s fail_rate=%.4f records=%d window_hours=%d",
		domain, severity, failRate, rate.TotalCount, a.cfg.WindowHours)

	if a.notifier != nil {
		// Notifier dispatch is best-effort; an error here (HTTP 500,
		// signature mismatch, etc.) is logged but never bubbles up to
		// the SMTP path. The webhook side already wraps the call in a
		// fire-and-forget goroutine, so this Notify is fast.
		if err := a.notifier.Notify(ctx, severity, domain, msg); err != nil {
			log.Printf("dmarc_alerter.notify_error: domain=%s severity=%s error=%v", domain, severity, err)
		}
	}
}
