// SPDX-License-Identifier: AGPL-3.0-or-later

// Package osprey emits relay events to an Osprey instance via Kafka.
//
// Events are emitted at key decision points in the relay pipeline:
// authentication, acceptance, delivery, and bounce processing. Each
// event carries the context needed for Osprey rules to evaluate
// sender reputation and render verdicts.
package osprey

import "time"

// Event types emitted by the relay.
const (
	EventRelayAttempt        = "relay_attempt"         // SMTP submission accepted
	EventRelayRejected       = "relay_rejected"        // SMTP submission rejected
	EventDeliveryResult      = "delivery_result"       // Terminal delivery state
	EventBounceReceived      = "bounce_received"       // Inbound DSN processed
	EventMemberSuspended     = "member_suspended"      // Auto-suspension triggered
	EventComplaintReceived   = "complaint_received"    // FBL/ARF complaint arrived
	EventDMARCReportIngested = "dmarc_report_ingested" // DMARC aggregate (rua) report parsed + stored
	EventDMARCWarningAlert   = "dmarc_warning_alert"   // domain DMARC fail-rate breached warning threshold
	EventDMARCFailureAlert   = "dmarc_failure_alert"   // domain DMARC fail-rate breached critical threshold
)

// Event is the envelope sent to Osprey's Kafka input topic.
// It matches the schema expected by osprey_worker.
type Event struct {
	SendTime time.Time  `json:"send_time"`
	Data     ActionData `json:"data"`
}

// ActionData carries the action metadata and payload.
type ActionData struct {
	ActionID   string    `json:"action_id"`
	ActionName string    `json:"action_name"`
	Data       EventData `json:"data"`
}

// EventData is the inner payload with relay-specific fields.
// Not all fields are populated for every event type.
type EventData struct {
	// Common
	EventType    string `json:"event_type"`
	SenderDID    string `json:"sender_did"`
	SenderDomain string `json:"sender_domain,omitempty"`
	// AccountClass is the operator-approved sender policy classification at
	// acceptance time. Osprey uses it only for narrow enterprise exceptions
	// to recipient-domain spray and the static hourly velocity block; it is
	// never a generic trust signal.
	AccountClass string `json:"account_class,omitempty"`

	// relay_attempt — no omitempty: 0 is meaningful (day-zero sender, first send)
	RecipientCount int   `json:"recipient_count,omitempty"`
	SendCount      int64 `json:"send_count"`
	MemberAgeDays  int   `json:"member_age_days"`
	// ContentFingerprint is a hex-sha256 over a normalized (subject, body)
	// pair, set by the relay for relay_attempt events. It lets downstream
	// correlation (admin queries today, an SML rule tomorrow) detect the
	// same message going out under multiple sender DIDs — the classic
	// signature of a coordinated spam campaign. The correlation rule
	// itself is explicitly deferred (see chainlink); cross-entity
	// queries aren't directly expressible in SML yet.
	ContentFingerprint string `json:"content_fingerprint,omitempty"`
	// Velocity counters enriched at emit time — no omitempty, 0 is a real value.
	// Osprey's SML stdlib has no windowed-count primitive, so the relay
	// pre-computes these so rules can do stateless burst/reputation checks.
	// Sub-hour granularity matters: a compromised account can fire 500
	// sends in 90 seconds and hourly counters wouldn't trip until the
	// window rolls over.
	SendsLastMinute                int `json:"sends_last_minute"`
	SendsLast5Minutes              int `json:"sends_last_5_minutes"`
	SendsLastHour                  int `json:"sends_last_hour"`
	HardBouncesLast24h             int `json:"hard_bounces_last_24h"`
	UniqueRecipientDomainsLastHour int `json:"unique_recipient_domains_last_hour"`
	SameContentRecipientsLastHour  int `json:"same_content_recipients_last_hour"`

	// relay_rejected
	RejectReason string `json:"reject_reason,omitempty"`

	// delivery_result
	RecipientDomain string  `json:"recipient_domain,omitempty"`
	DeliveryStatus  string  `json:"delivery_status,omitempty"` // "sent" or "bounced"
	SMTPCode        int     `json:"smtp_code,omitempty"`
	BounceRate      float64 `json:"bounce_rate,omitempty"`

	// bounce_received
	BounceType string `json:"bounce_type,omitempty"` // "hard" or "soft"
	Details    string `json:"details,omitempty"`

	// member_suspended
	Reason string `json:"reason,omitempty"`

	// complaint_received — Feedback Loop (ARF) complaint from Gmail/Yahoo/etc.
	// FeedbackType is the ARF category ("abuse", "fraud", "not-spam").
	// ProviderUA identifies the reporter ("Gmail-Feedback-Loop", "YahooABI")
	// so rules can weight complaints by provider reliability.
	FeedbackType string `json:"feedback_type,omitempty"`
	ProviderUA   string `json:"provider_ua,omitempty"`

	// dmarc_report_ingested — fields lifted off the parsed AggregateReport.
	// ReporterOrg is the org_name (e.g. "google.com", "outlook.com");
	// DMARCReportDomain is policy_published/domain (the sending domain the
	// report covers); DMARCReportID is the composite "<org>:<report_id>"
	// dedup key matching dmarc_reports.report_id.
	ReporterOrg       string `json:"reporter_org,omitempty"`
	DMARCReportDomain string `json:"dmarc_report_domain,omitempty"`
	DMARCReportID     string `json:"dmarc_report_id,omitempty"`
	DMARCRecordCount  int    `json:"dmarc_record_count,omitempty"`

	// dmarc_warning_alert / dmarc_failure_alert — the alerter populates
	// these on a pass-rate breach. DMARCFailRate is 1.0 - pass_rate over
	// the alerter's lookback window (default 7d); Severity is "warning"
	// or "critical" so downstream rules can branch without re-deriving
	// it from the event type. Reason is a short operator-facing string
	// (e.g. "fail rate 31.2% over 412 records").
	DMARCFailRate float64 `json:"dmarc_fail_rate,omitempty"`
	Severity      string  `json:"severity,omitempty"`
}
