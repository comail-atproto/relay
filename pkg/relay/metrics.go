// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds all Prometheus metrics for the relay.
type Metrics struct {
	reviewSpool *Spool
	// Counters
	MessagesAccepted             prometheus.Counter
	MessagesRejected             *prometheus.CounterVec // reason: auth_failed, rate_limit, domain_mismatch, label_denied, queue_full, osprey_suspended, suppressed, smuggling_guard
	MessagesSent                 prometheus.Counter
	DeliveryAttempts             *prometheus.CounterVec // status: sent, bounced, deferred, provider_blocked, provider_held
	DeliveryTLS                  *prometheus.CounterVec // outcome: verified, unverified, handshake_failed, not_offered
	BouncesTotal                 *prometheus.CounterVec // type: hard, soft
	SuppressionsRecorded         *prometheus.CounterVec // source: bounce, complaint or fbl; unsubscribe and operator writes are counted at their own surfaces
	FBLRecipientResolution       *prometheus.CounterVec // result: matched or missing when resolving complaint suppressions
	MessagesByCategory           *prometheus.CounterVec // category: the sender's X-Atmos-Category claim, "untagged" when absent/unrecognized; per-member attribution lives in messages.category
	ProviderBlocksTotal          *prometheus.CounterVec // provider, reason: shared-IP/network policy blocks excluded from member reputation
	ProviderHoldPreventionsTotal *prometheus.CounterVec // provider: SMTP connections prevented by an active hold
	AuthAttempts                 *prometheus.CounterVec // result: success, failure, throttled
	RateLimitHits                *prometheus.CounterVec // limit_type: hourly, daily, global, domain_hourly, domain_daily
	OrphanDeliveries             *prometheus.CounterVec // status: sent, bounced, undeliverable, provider_blocked, provider_hold_expired
	OrphanReconciled             prometheus.Counter     // status=queued rows the janitor closed because no spool file exists
	GoroutineCrashes             *prometheus.CounterVec // name — recovered panics in background goroutines

	// Multi-recipient SMTP DATA outcomes. When a single DATA fans out
	// to N recipients and a subset fail to enqueue, we accept the DATA (250)
	// to avoid duplicating the successful recipients on client retry, and
	// instead surface the failures here.
	PartialDeliveries         prometheus.Counter     // DATA accepted with at least one recipient failed
	PartialDeliveryRecipients *prometheus.CounterVec // outcome: succeeded, failed — per-recipient counts inside a partial-delivery DATA

	// Member-hash cache. Negative cache + rebuild rate-limit defend
	// against random-VERP DoS at port 25.
	MemberHashLookups   *prometheus.CounterVec // outcome: hit, neg_hit, miss
	MemberHashRebuilds  *prometheus.CounterVec // outcome: ran, skipped
	MemberHashCacheSize *prometheus.GaugeVec   // kind: positive, negative

	// HTTP request tracking
	HTTPRequestsTotal   *prometheus.CounterVec   // host, method, path, status
	HTTPRequestDuration *prometheus.HistogramVec // host, method, path

	// Enrollment funnel
	EnrollFunnel *prometheus.CounterVec // step: marketing, landing, auth_start, enroll_start, enroll_verify, enroll_success, attest_start, attest_callback

	// Gauges
	DeliveryReviewEntries  prometheus.GaugeFunc
	DeliveryReviewReadable prometheus.GaugeFunc
	DeliveryQueueDepth     prometheus.Gauge
	MembersTotal           *prometheus.GaugeVec // status: active, suspended
	// LifetimeSignups and LifetimeMessagesSent come from Relay's persistent
	// lifetime counters. MembersTotal counts current members. The separate
	// MessagesSent counter resets when the process restarts.
	LifetimeSignups      prometheus.Gauge
	LifetimeMessagesSent prometheus.Gauge
	LabelerReachable     prometheus.Gauge
	OspreyReachable      prometheus.Gauge
	ProviderHoldsActive  *prometheus.GaugeVec // provider: 1 when the durable circuit breaker is active

	// SQLite connection-pool observability. Gauges sampled
	// from sql.DB.Stats() periodically; counters incremented when a
	// returned error matches the SQLITE_BUSY/locked signature.
	SQLiteOpenConnections prometheus.Gauge
	SQLiteInUse           prometheus.Gauge
	SQLiteIdle            prometheus.Gauge
	SQLiteWaitCount       prometheus.Gauge       // cumulative since process start
	SQLiteWaitDurationSec prometheus.Gauge       // cumulative seconds since process start
	SQLiteBusyErrors      *prometheus.CounterVec // op: insert, update, query, exec — best-effort classification at hot writers

	// Osprey enforcement counters
	OspreyChecksTotal *prometheus.CounterVec // result: allowed, blocked

	// Osprey event emission counters
	OspreyEventsEmitted      *prometheus.CounterVec // event_type
	OspreyEventsFailed       *prometheus.CounterVec // event_type
	OspreyEventsSpooled      *prometheus.CounterVec // event_type — events landed in the on-disk DLQ
	OspreyEventsReplayed     *prometheus.CounterVec // event_type — DLQ entries that finally reached the broker
	OspreyEventsDropped      *prometheus.CounterVec // reason — permanent loss (overflow, corrupt)
	OspreyDisabled           prometheus.Gauge       // 1 when the emitter is Noop (Kafka misconfigured), 0 when active
	OspreySpoolDepth         prometheus.Gauge       // current DLQ size
	OspreyColdCacheDecisions *prometheus.CounterVec // decision: allowed, denied — fires when Osprey is unreachable AND no cache entry

	// FBL/ARF complaint tracking
	ComplaintsTotal *prometheus.CounterVec // feedback_type, provider

	// The domain pause evaluator samples bounce and complaint rates on
	// each tick. The rates are fractions from 0 to 1. Gauges are limited
	// to enrolled member domains.
	DomainBounceRate    *prometheus.GaugeVec // domain
	DomainComplaintRate *prometheus.GaugeVec // domain

	// Attestation drift: 1 when a domain belongs to
	// an active member whose DID has no effective verified-mail-operator
	// label at the labeler, 0 when the attestation is present. Sampled
	// by the periodic attestation-drift reconciler; detection only —
	// the relay never writes attestations. Cardinality is bounded by
	// the number of active member domains; series for domains that
	// leave the roster are deleted by the reconciler.
	AttestationDrift *prometheus.GaugeVec // domain

	// OAuth callback results
	OAuthCallbacks *prometheus.CounterVec // type: enroll_auth, recovery, attestation, error

	// Operator portal access observability: a single
	// counter behind the operator dashboard gate + handoff. Results:
	//   established — /ui/auth/handoff planted a fresh operator cookie
	//                (the cross-host OAuth→cookie step succeeded)
	//   refreshed   — the sliding refresh re-minted an already-valid
	//                session past half its lifetime (active use)
	//   granted     — the gate authorized a dashboard request (per serve)
	//   denied      — the gate denied (no-cookie / verify-failed /
	//                role-lookup-error / not-operator)
	// Designed for a Grafana panel: rate(est) = access rate,
	// rate(denied) = the "re-auth every tab" symptom signal, and
	// rate(refreshed)/rate(granted) = sliding-refresh health. did is
	// intentionally NOT a label (PII + cardinality); correlate via the
	// structured operator.dashboard.access log line instead.
	OperatorPortalAccess *prometheus.CounterVec // result: established, refreshed, granted, denied

	// System-mail (opmail) delivery
	OpMailSent   *prometheus.CounterVec // kind: operator_ping, member_welcome, key_regenerated, fbl_complaint, email_verification
	OpMailFailed *prometheus.CounterVec // kind

	// Inbound mail classification + forwarding (Phase 1b)
	InboundMessages  *prometheus.CounterVec // classification: verp_bounce, srs_bounce, reply, postmaster
	RepliesForwarded *prometheus.CounterVec // status: sent, failed
	InboundRejected  *prometheus.CounterVec // reason: rate_limit

	InboxRecipientLookups *prometheus.CounterVec // outcome: routed, not_inbox, error, timeout, session_limit, concurrency_limit
	InboxDomainSigning    *prometheus.CounterVec // operation: authorize_provision, authorize_send, provision; outcome: success, refused, error

	// Labeler admin RPC outcomes — revoke + reverify are best-effort
	// (delete shouldn't block on labeler reachability), so they're
	// logged-and-continued rather than retried. This counter is the
	// only operator-visible signal that something's wrong; alert on
	// non-zero status="error" rate sustained over time. Caught the
	// 404 misconfig that masked the public-Caddy /admin/* backstop.
	LabelerAdminCalls *prometheus.CounterVec // operation: revoke|reverify, status: ok|error

	// Durable revoke-queue depth + oldest age. The
	// admin-delete path enqueues into pending_revocations and the
	// background worker drains it with retry + backoff. A non-zero,
	// growing depth or large oldest-age means the labeler-side revoke
	// is failing and members the relay deleted are still being
	// labeled. Alert on depth>5 OR oldest>1h per the design doc.
	PendingRevocations             prometheus.Gauge
	PendingRevocationOldestSeconds prometheus.Gauge

	// Durable unrevoke-queue depth + oldest age. The
	// re-enrollment path enqueues into pending_unrevocations and the
	// background worker drains it with retry + backoff. A non-zero,
	// growing depth means the labeler-side clear is failing and
	// re-enrolled DIDs are still blocked from accepting attestations.
	PendingUnrevocations             prometheus.Gauge
	PendingUnrevocationOldestSeconds prometheus.Gauge

	// Osprey events consumer health
	EventsConsumerLastIngestTimestamp prometheus.Gauge   // Unix timestamp of last successful consume
	EventsConsumerOffset              prometheus.Gauge   // Last consumed Kafka offset
	EventsConsumerReadErrors          prometheus.Counter // Transient Kafka read failures in the poll loop

	// Inbound webhook delivery worker. Depth +
	// oldest-age gauges are sampled each drain cycle; counters
	// increment on terminal outcomes. The queue_depth/olest two-signal
	// alert (depth>0 AND oldest>2h) catches a stuck worker or a
	// persistently failing endpoint without false-pages on an empty
	// queue. dead_letter_total delta drives a separate warning — every
	// dead-letter is a message the member's app never received.
	InboundWebhookQueueDepth      prometheus.Gauge
	InboundWebhookOldestSeconds   prometheus.Gauge
	InboundWebhookDeliveredTotal  prometheus.Counter
	InboundWebhookFailedTotal     prometheus.Counter
	InboundWebhookDeadLetterTotal prometheus.Counter
}

// NewMetrics creates and registers all relay metrics with the given registerer.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		MessagesAccepted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_relay_messages_accepted_total",
			Help: "Total messages accepted for delivery.",
		}),
		MessagesRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_messages_rejected_total",
			Help: "Total messages rejected, by reason.",
		}, []string{"reason"}),
		MessagesSent: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_relay_messages_sent_total",
			Help: "Total messages successfully delivered.",
		}),
		DeliveryAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_delivery_attempts_total",
			Help: "Total delivery attempts, by outcome.",
		}, []string{"status"}),
		DeliveryTLS: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_delivery_tls_total",
			Help: "Direct-MX delivery attempts by TLS disposition (verified, unverified, handshake_failed, not_offered). Opportunistic TLS per RFC 7435 — unverified is delivered, handshake_failed is deferred (chainlink #1659).",
		}, []string{"outcome"}),
		OrphanDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_orphan_deliveries_total",
			Help: "Delivery callbacks for spool entries with no backing messages row.",
		}, []string{"status"}),
		OrphanReconciled: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_relay_orphan_reconciled_total",
			Help: "Queued message rows closed by the orphan-reconciliation janitor because no spool file exists.",
		}),
		GoroutineCrashes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_goroutine_crashes_total",
			Help: "Background goroutine panics recovered by GoSafe, by goroutine name.",
		}, []string{"name"}),
		PartialDeliveries: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_relay_partial_deliveries_total",
			Help: "Multi-RCPT DATA messages accepted with at least one recipient failing to enqueue.",
		}),
		PartialDeliveryRecipients: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_partial_delivery_recipients_total",
			Help: "Per-recipient outcomes inside multi-RCPT DATA messages, by outcome.",
		}, []string{"outcome"}),
		MemberHashLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_member_hash_lookups_total",
			Help: "Inbound VERP member-hash lookups, by outcome.",
		}, []string{"outcome"}),
		MemberHashRebuilds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_member_hash_rebuilds_total",
			Help: "Member-hash cache rebuilds, by outcome.",
		}, []string{"outcome"}),
		MemberHashCacheSize: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_relay_member_hash_cache_size",
			Help: "Member-hash cache size, by kind (positive=enrolled members, negative=cached misses).",
		}, []string{"kind"}),
		SQLiteOpenConnections: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_sqlite_open_connections",
			Help: "sql.DB.Stats().OpenConnections — total connections open to SQLite.",
		}),
		SQLiteInUse: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_sqlite_in_use",
			Help: "sql.DB.Stats().InUse — connections currently checked out and busy executing a query.",
		}),
		SQLiteIdle: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_sqlite_idle",
			Help: "sql.DB.Stats().Idle — connections currently idle in the pool.",
		}),
		SQLiteWaitCount: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_sqlite_wait_count",
			Help: "sql.DB.Stats().WaitCount — cumulative number of connections that had to wait for a free slot.",
		}),
		SQLiteWaitDurationSec: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_sqlite_wait_duration_seconds",
			Help: "sql.DB.Stats().WaitDuration — cumulative seconds waited for a free connection.",
		}),
		SQLiteBusyErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_sqlite_busy_errors_total",
			Help: "SQLite errors classified as SQLITE_BUSY/locked at hot-path writers.",
		}, []string{"op"}),
		BouncesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_bounces_total",
			Help: "Total bounces received, by type.",
		}, []string{"type"}),
		SuppressionsRecorded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_suppressions_recorded_total",
			Help: "Suppression rows written by the relay's automated writers, by source.",
		}, []string{"source"}),
		FBLRecipientResolution: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_fbl_recipient_resolution_total",
			Help: "Authenticated FBL recipient resolution results for complaint suppression writes.",
		}, []string{"result"}),
		MessagesByCategory: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_messages_by_category_total",
			Help: "Accepted recipient rows by the sender's X-Atmos-Category claim.",
		}, []string{"category"}),
		ProviderBlocksTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_provider_policy_blocks_total",
			Help: "Terminal provider blocks on the shared sending IP/network, excluded from member bounce reputation.",
		}, []string{"provider", "reason"}),
		ProviderHoldPreventionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_provider_hold_preventions_total",
			Help: "Outbound SMTP connections prevented by an active provider delivery hold.",
		}, []string{"provider"}),
		AuthAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_auth_attempts_total",
			Help: "Total SMTP AUTH attempts, by result.",
		}, []string{"result"}),
		RateLimitHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_ratelimit_hits_total",
			Help: "Total rate limit hits, by limit type.",
		}, []string{"limit_type"}),
		HTTPRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmos_http_requests_total",
			Help: "Total HTTP requests by host, method, path, and status code.",
		}, []string{"host", "method", "path", "status"}),
		HTTPRequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "atmos_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds by host, method, and path.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"host", "method", "path"}),
		EnrollFunnel: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmos_enroll_funnel_total",
			Help: "Enrollment funnel step visits.",
		}, []string{"step"}),
		DeliveryQueueDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_delivery_queue_depth",
			Help: "Current number of messages in the delivery queue.",
		}),
		MembersTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_relay_members_total",
			Help: "Current number of members, by status.",
		}, []string{"status"}),
		LifetimeSignups: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_lifetime_signups_total",
			Help: "All-time count of members ever created (monotonic; survives the message purge and account deletion).",
		}),
		LifetimeMessagesSent: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_lifetime_messages_sent_total",
			Help: "All-time count of emails ever delivered (monotonic; exact from the lifetime_counters migration forward).",
		}),
		LabelerReachable: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_labeler_reachable",
			Help: "Whether the labeler is reachable (1=yes, 0=no).",
		}),
		OspreyReachable: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_osprey_reachable",
			Help: "Whether the Osprey enforcement API is reachable (1=yes, 0=no).",
		}),
		ProviderHoldsActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_relay_provider_hold_active",
			Help: "Whether the durable delivery circuit breaker is active for a provider (1=yes, 0=no).",
		}, []string{"provider"}),
		OspreyChecksTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_checks_total",
			Help: "Osprey enforcement checks, by result.",
		}, []string{"result"}),
		OspreyEventsSpooled: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_events_spooled_total",
			Help: "Osprey events that failed to reach Kafka and were spooled to disk for replay.",
		}, []string{"event_type"}),
		OspreyEventsReplayed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_events_replayed_total",
			Help: "Osprey events drained from the on-disk DLQ back to Kafka.",
		}, []string{"event_type"}),
		OspreyEventsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_events_dropped_total",
			Help: "Osprey events permanently lost (DLQ overflow, corrupt entries).",
		}, []string{"reason"}),
		OspreyDisabled: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_osprey_disabled",
			Help: "1 if the Osprey emitter is configured as Noop (Kafka broker missing); 0 if active.",
		}),
		OspreySpoolDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_osprey_spool_depth",
			Help: "Number of events currently sitting in the Osprey on-disk DLQ awaiting replay.",
		}),
		OspreyColdCacheDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_cold_cache_decisions_total",
			Help: "Cold-cache+unreachable enforcer decisions, by outcome (denied=fail-closed, allowed=fail-open).",
		}, []string{"decision"}),
		OspreyEventsEmitted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_events_emitted_total",
			Help: "Osprey events confirmed by Kafka broker (post-Completion), by event type.",
		}, []string{"event_type"}),
		OspreyEventsFailed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_osprey_events_failed_total",
			Help: "Osprey events that failed to write to Kafka (marshal, sync buffer-full, or async broker error), by event type.",
		}, []string{"event_type"}),
		ComplaintsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_complaints_total",
			Help: "Total FBL/ARF complaints received.",
		}, []string{"feedback_type", "provider"}),
		DomainBounceRate: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_relay_domain_bounce_rate",
			Help: "Rolling-window bounce rate (0.0..1.0) per sending domain as last computed by the auto-pause evaluator.",
		}, []string{"domain"}),
		DomainComplaintRate: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmosphere_relay_domain_complaint_rate",
			Help: "Rolling-window FBL/ARF complaint rate (0.0..1.0) per sending domain as last computed by the auto-pause evaluator.",
		}, []string{"domain"}),
		AttestationDrift: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "atmos_relay_attestation_drift",
			Help: "1 when an active member domain's DID has no effective verified-mail-operator label at the labeler (attestation drift, chainlink #431), 0 when healthy. Alert on any sustained 1.",
		}, []string{"domain"}),
		OpMailSent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_opmail_sent_total",
			Help: "System-mail messages successfully delivered, by kind.",
		}, []string{"kind"}),
		OpMailFailed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_opmail_failed_total",
			Help: "System-mail messages that failed delivery, by kind.",
		}, []string{"kind"}),
		InboundMessages: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_inbound_messages_total",
			Help: "Inbound messages received on :25, by classification.",
		}, []string{"classification"}),
		RepliesForwarded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_replies_forwarded_total",
			Help: "Outcome of reply-forwarding attempts, by status.",
		}, []string{"status"}),
		InboundRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_inbound_rejected_total",
			Help: "Inbound SMTP sessions rejected before classification, by reason.",
		}, []string{"reason"}),
		InboxRecipientLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_inbox_recipient_lookups_total",
			Help: "Inbox recipient classifications, by outcome.",
		}, []string{"outcome"}),
		InboxDomainSigning: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_inbox_domain_signing_total",
			Help: "Inbox domain signing operations, by operation and outcome.",
		}, []string{"operation", "outcome"}),
		LabelerAdminCalls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_relay_labeler_admin_calls_total",
			Help: "Calls to the labeler's /admin/* endpoints (revoke, reverify), labelled by operation and outcome. Best-effort paths — sustained status=\"error\" rate indicates a config or reachability problem.",
		}, []string{"operation", "status"}),
		PendingRevocations: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_pending_revocations",
			Help: "Current depth of the durable label-revocation queue (chainlink #906). A non-zero, growing value means relay-side member deletes are landing in the queue faster than the worker is draining them to the labeler.",
		}),
		PendingRevocationOldestSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_pending_revocation_oldest_seconds",
			Help: "Age, in seconds, of the oldest row in the durable label-revocation queue. A large value indicates a single stuck DID — usually the labeler is unreachable or returning a sustained 5xx.",
		}),
		PendingUnrevocations: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_pending_unrevocations",
			Help: "Current depth of the durable label-unrevocation queue (chainlink #1005). A non-zero, growing value means re-enrollments are landing in the queue faster than the worker is draining them to the labeler.",
		}),
		PendingUnrevocationOldestSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_pending_unrevocation_oldest_seconds",
			Help: "Age, in seconds, of the oldest row in the durable label-unrevocation queue. A large value indicates a single stuck DID — usually the labeler is unreachable or returning a sustained 5xx.",
		}),
		EventsConsumerLastIngestTimestamp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_events_consumer_last_ingest_timestamp_seconds",
			Help: "Unix timestamp of the last successfully consumed Osprey event.",
		}),
		EventsConsumerOffset: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "atmosphere_relay_events_consumer_offset",
			Help: "Kafka offset of the last successfully consumed Osprey event.",
		}),
		EventsConsumerReadErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "atmosphere_relay_events_consumer_read_errors_total",
			Help: "Transient Kafka read failures in the Osprey event-consumer poll loop. A sustained rate signals a connectivity problem; idle periods do not increment this counter.",
		}),
		OAuthCallbacks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmos_enroll_oauth_callbacks_total",
			// No member handle label (Gitea #1465): a per-member atproto
			// handle is PII and unbounded-cardinality. Result type only.
			Help: "OAuth callback completions, by result type.",
		}, []string{"type"}),
		OperatorPortalAccess: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "atmosphere_operator_portal_access_total",
			Help: "Operator dashboard access outcomes (established/refreshed/granted/denied) behind the atproto-OAuth gate. Pair with the operator.dashboard.access / operator.dashboard.deny structured logs for did-level correlation.",
		}, []string{"result"}),
		InboundWebhookQueueDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_inbound_webhook_queue_depth",
			Help: "Current depth of the inbound-webhook delivery queue (queued rows). Set each drain cycle by the P2 worker (chainlink #1528).",
		}),
		InboundWebhookOldestSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "comail_inbound_webhook_oldest_seconds",
			Help: "Age, in seconds, of the oldest queued inbound-webhook delivery. A large value with non-zero depth means the worker is stuck or endpoints are persistently failing (chainlink #1528).",
		}),
		InboundWebhookDeliveredTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "comail_inbound_webhook_delivered_total",
			Help: "Inbound-webhook deliveries that received a 2xx response (chainlink #1528 P2).",
		}),
		InboundWebhookFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "comail_inbound_webhook_failed_total",
			Help: "Inbound-webhook delivery attempts that received a non-2xx or transport error (chainlink #1528 P2). Each failure schedules a retry; after MaxInboundWebhookAttempts the row moves to dead_letter.",
		}),
		InboundWebhookDeadLetterTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "comail_inbound_webhook_dead_letter_total",
			Help: "Inbound-webhook deliveries that exhausted all retry attempts and moved to dead_letter (chainlink #1528 P2). Alert on any delta > 0.",
		}),
	}

	// Pull file state only when Prometheus collects metrics, not on each send.
	// This keeps a large retained spool from slowing ordinary queue traffic.
	m.DeliveryReviewEntries = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "atmosphere_relay_delivery_review_entries", Help: "Stranded spool entries needing operator review, excluding active SMTP attempts; NaN when unreadable."}, func() float64 {
		if m.reviewSpool == nil {
			return 0
		}
		entries, err := m.reviewSpool.reviewEntries()
		if err != nil {
			return math.NaN()
		}
		return float64(len(entries))
	})
	m.DeliveryReviewReadable = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "atmosphere_relay_delivery_review_readable", Help: "Whether the delivery review spool can be read at collection time."}, func() float64 {
		if m.reviewSpool == nil {
			return 0
		}
		if _, err := m.reviewSpool.reviewEntries(); err != nil {
			return 0
		}
		return 1
	})
	reg.MustRegister(
		m.DeliveryReviewEntries, m.DeliveryReviewReadable,
		m.MessagesAccepted,
		m.MessagesRejected,
		m.MessagesSent,
		m.DeliveryAttempts,
		m.DeliveryTLS,
		m.BouncesTotal,
		m.SuppressionsRecorded,
		m.FBLRecipientResolution,
		m.MessagesByCategory,
		m.ProviderBlocksTotal,
		m.ProviderHoldPreventionsTotal,
		m.OrphanDeliveries,
		m.OrphanReconciled,
		m.GoroutineCrashes,
		m.PartialDeliveries,
		m.PartialDeliveryRecipients,
		m.MemberHashLookups,
		m.MemberHashRebuilds,
		m.MemberHashCacheSize,
		m.SQLiteOpenConnections,
		m.SQLiteInUse,
		m.SQLiteIdle,
		m.SQLiteWaitCount,
		m.SQLiteWaitDurationSec,
		m.SQLiteBusyErrors,
		m.AuthAttempts,
		m.RateLimitHits,
		m.DeliveryQueueDepth,
		m.MembersTotal,
		m.LifetimeSignups,
		m.LifetimeMessagesSent,
		m.LabelerReachable,
		m.OspreyReachable,
		m.ProviderHoldsActive,
		m.OspreyChecksTotal,
		m.OspreyEventsEmitted,
		m.OspreyEventsFailed,
		m.OspreyEventsSpooled,
		m.OspreyEventsReplayed,
		m.OspreyEventsDropped,
		m.OspreyDisabled,
		m.OspreySpoolDepth,
		m.OspreyColdCacheDecisions,
		m.ComplaintsTotal,
		m.DomainBounceRate,
		m.DomainComplaintRate,
		m.AttestationDrift,
		m.InboundMessages,
		m.RepliesForwarded,
		m.InboundRejected,
		m.InboxRecipientLookups,
		m.InboxDomainSigning,
		m.HTTPRequestsTotal,
		m.HTTPRequestDuration,
		m.EnrollFunnel,
		m.OAuthCallbacks,
		m.OpMailSent,
		m.OpMailFailed,
		m.LabelerAdminCalls,
		m.PendingRevocations,
		m.PendingRevocationOldestSeconds,
		m.PendingUnrevocations,
		m.PendingUnrevocationOldestSeconds,
		m.EventsConsumerLastIngestTimestamp,
		m.EventsConsumerOffset,
		m.EventsConsumerReadErrors,
		m.OperatorPortalAccess,
		m.InboundWebhookQueueDepth,
		m.InboundWebhookOldestSeconds,
		m.InboundWebhookDeliveredTotal,
		m.InboundWebhookFailedTotal,
		m.InboundWebhookDeadLetterTotal,
	)
	m.MessagesRejected.WithLabelValues("auth_failed")
	m.MessagesRejected.WithLabelValues("rate_limit")
	m.MessagesRejected.WithLabelValues("domain_mismatch")
	m.MessagesRejected.WithLabelValues("label_denied")
	m.MessagesRejected.WithLabelValues("queue_full")
	m.MessagesRejected.WithLabelValues("osprey_suspended")
	m.MessagesRejected.WithLabelValues("suppressed")
	m.MessagesRejected.WithLabelValues("smuggling_guard")
	m.MessagesRejected.WithLabelValues("delivery_failed")
	m.MessagesRejected.WithLabelValues("recipient_domain_nonmail")
	m.PartialDeliveryRecipients.WithLabelValues("succeeded")
	m.PartialDeliveryRecipients.WithLabelValues("failed")
	m.MemberHashLookups.WithLabelValues("hit")
	m.MemberHashLookups.WithLabelValues("neg_hit")
	m.MemberHashLookups.WithLabelValues("miss")
	m.MemberHashRebuilds.WithLabelValues("ran")
	m.MemberHashRebuilds.WithLabelValues("skipped")
	m.MemberHashCacheSize.WithLabelValues("positive")
	m.MemberHashCacheSize.WithLabelValues("negative")
	m.DeliveryAttempts.WithLabelValues("sent")
	m.DeliveryAttempts.WithLabelValues("bounced")
	m.DeliveryAttempts.WithLabelValues("deferred")
	m.DeliveryAttempts.WithLabelValues(DeliveryStatusProviderBlocked)
	m.DeliveryAttempts.WithLabelValues(DeliveryStatusProviderHeld)
	// Pre-seed all TLS outcomes so the alerter's first scrape sees a 0
	// baseline instead of an absent series (same rationale as the
	// verp_bounce pre-init the dead-pipeline detector relies on).
	m.DeliveryTLS.WithLabelValues(tlsOutcomeVerified)
	m.DeliveryTLS.WithLabelValues(tlsOutcomeUnverified)
	m.DeliveryTLS.WithLabelValues(tlsOutcomeHandshakeFailed)
	m.DeliveryTLS.WithLabelValues(tlsOutcomeNotOffered)
	m.BouncesTotal.WithLabelValues("hard")
	m.BouncesTotal.WithLabelValues("soft")
	m.SuppressionsRecorded.WithLabelValues("bounce")
	for _, result := range []string{"matched", "missing"} {
		m.FBLRecipientResolution.WithLabelValues(result)
	}
	for _, c := range []MessageCategory{
		CategoryDefault, CategoryLoginLink, CategoryPasswordReset, CategoryOTP,
		CategoryVerification, CategoryBulk, CategoryBroadcast,
	} {
		m.MessagesByCategory.WithLabelValues(c.MetricLabel())
	}
	for _, reason := range []string{"s3150", "banned_ip", "banned_sender_ip"} {
		m.ProviderBlocksTotal.WithLabelValues("microsoft", reason)
	}
	m.ProviderHoldPreventionsTotal.WithLabelValues("microsoft")
	m.ProviderHoldsActive.WithLabelValues("microsoft").Set(0)
	m.AuthAttempts.WithLabelValues("success")
	m.AuthAttempts.WithLabelValues("failure")
	m.AuthAttempts.WithLabelValues("throttled")
	m.RateLimitHits.WithLabelValues("hourly")
	m.RateLimitHits.WithLabelValues("daily")
	m.RateLimitHits.WithLabelValues("global")
	// Per-domain warming gate rejections: pre-registered
	// so the per-domain limit_type series exist from t=0 for dashboards/alerts.
	m.RateLimitHits.WithLabelValues("domain_hourly")
	m.RateLimitHits.WithLabelValues("domain_daily")
	m.MembersTotal.WithLabelValues("active")
	m.MembersTotal.WithLabelValues("suspended")
	m.OspreyChecksTotal.WithLabelValues("allowed")
	m.OspreyChecksTotal.WithLabelValues("blocked")
	m.OspreyEventsEmitted.WithLabelValues("relay_attempt")
	m.OspreyEventsEmitted.WithLabelValues("relay_rejected")
	m.OspreyEventsEmitted.WithLabelValues("delivery_result")
	m.OspreyEventsEmitted.WithLabelValues("bounce_received")
	m.OspreyEventsEmitted.WithLabelValues("member_suspended")
	m.OspreyEventsEmitted.WithLabelValues("complaint_received")
	m.OspreyEventsFailed.WithLabelValues("relay_attempt")
	m.OspreyEventsFailed.WithLabelValues("relay_rejected")
	m.OspreyEventsFailed.WithLabelValues("delivery_result")
	m.OspreyEventsFailed.WithLabelValues("bounce_received")
	m.OspreyEventsFailed.WithLabelValues("member_suspended")
	m.OspreyEventsFailed.WithLabelValues("complaint_received")
	for _, ft := range []string{"abuse", "fraud", "not-spam", "other"} {
		for _, p := range []string{"gmail", "microsoft", "yahoo", "other"} {
			m.ComplaintsTotal.WithLabelValues(ft, p)
		}
	}
	m.InboundMessages.WithLabelValues("verp_bounce")
	m.InboundMessages.WithLabelValues("verp_canary")
	m.InboundMessages.WithLabelValues("srs_bounce")
	m.InboundMessages.WithLabelValues("reply")
	m.InboundMessages.WithLabelValues("postmaster")
	m.RepliesForwarded.WithLabelValues("sent")
	m.RepliesForwarded.WithLabelValues("failed")
	for _, outcome := range []string{"routed", "not_inbox", "error", "timeout", "session_limit", "concurrency_limit"} {
		m.InboxRecipientLookups.WithLabelValues(outcome)
	}
	for _, operation := range []string{"authorize_provision", "authorize_send", "provision"} {
		for _, outcome := range []string{"success", "refused", "error"} {
			m.InboxDomainSigning.WithLabelValues(operation, outcome)
		}
	}
	for _, op := range []string{"revoke", "reverify"} {
		for _, status := range []string{"ok", "error"} {
			m.LabelerAdminCalls.WithLabelValues(op, status)
		}
	}
	for _, step := range []string{"marketing", "landing", "auth_start", "enroll_start", "enroll_verify", "enroll_success", "attest_start", "attest_callback"} {
		m.EnrollFunnel.WithLabelValues(step)
	}
	for _, kind := range []string{"operator_ping", "member_welcome", "key_regenerated", "fbl_complaint", "email_verification"} {
		m.OpMailSent.WithLabelValues(kind)
		m.OpMailFailed.WithLabelValues(kind)
	}
	for _, result := range []string{"established", "refreshed", "granted", "denied"} {
		m.OperatorPortalAccess.WithLabelValues(result)
	}
	// OAuthCallbacks: handle label is dynamic, skip pre-initialization.

	return m
}

// SetDomainBounceRate publishes the rolling-window bounce rate (fraction
// in [0,1]) for a single sending domain. Called by the domain-pause
// evaluator on each tick, including ticks below the min-sends gate
// (in which case the rate is reset to 0 so a stale spike doesn't linger
// on the dashboard after volume drops).
func (m *Metrics) SetDomainBounceRate(domain string, rate float64) {
	m.DomainBounceRate.WithLabelValues(domain).Set(rate)
}

// SetDomainComplaintRate publishes the rolling-window FBL/ARF complaint
// rate (fraction in [0,1]) for a single sending domain. Same shape and
// semantics as SetDomainBounceRate; see that comment.
func (m *Metrics) SetDomainComplaintRate(domain string, rate float64) {
	m.DomainComplaintRate.WithLabelValues(domain).Set(rate)
}

// SetAttestationDrift publishes the attestation-drift verdict for a
// single member domain: 1 = active member, no effective
// verified-mail-operator label at the labeler; 0 = attestation present.
// Called by the attestation-drift reconciler on each sweep.
func (m *Metrics) SetAttestationDrift(domain string, drifting bool) {
	v := 0.0
	if drifting {
		v = 1.0
	}
	m.AttestationDrift.WithLabelValues(domain).Set(v)
}

// ClearAttestationDrift drops the drift series for a domain that left
// the active roster (deleted, or its member suspended), so a stale
// drifting=1 series can't page an operator about a domain that no
// longer exists.
func (m *Metrics) ClearAttestationDrift(domain string) {
	m.AttestationDrift.DeleteLabelValues(domain)
}

// RecordEnrollStep increments the enrollment funnel counter for the given step.
func (m *Metrics) RecordEnrollStep(step string) {
	m.EnrollFunnel.WithLabelValues(step).Inc()
}

// RecordOAuthCallback increments the OAuth callback counter for the given type.
func (m *Metrics) RecordOAuthCallback(callbackType string) {
	m.OAuthCallbacks.WithLabelValues(callbackType).Inc()
}

// RecordOpMailSent increments the system-mail sent counter for the given kind.
func (m *Metrics) RecordOpMailSent(kind string) {
	m.OpMailSent.WithLabelValues(kind).Inc()
}

// RecordOpMailFailed increments the system-mail failure counter for the given kind.
func (m *Metrics) RecordOpMailFailed(kind string) {
	m.OpMailFailed.WithLabelValues(kind).Inc()
}

// RecordEventConsumed updates the consumer-lag gauges after a successful
// Osprey event ingest. Called only after the matching Kafka offset commits.
func (m *Metrics) RecordEventConsumed(offset int64) {
	m.EventsConsumerLastIngestTimestamp.SetToCurrentTime()
	m.EventsConsumerOffset.Set(float64(offset))
}

// RecordConsumerReadError counts a transient Kafka read failure in the
// Osprey event-consumer poll loop. A sustained rate is an unambiguous
// Kafka-unreachability signal. Unlike the last-ingest gauge, it never
// moves during idle traffic, so it can be alerted on without false pages.
func (m *Metrics) RecordConsumerReadError() {
	m.EventsConsumerReadErrors.Inc()
}

// RecordInbound implements relay.InboundMetrics.
func (m *Metrics) RecordInbound(classification string) {
	m.InboundMessages.WithLabelValues(classification).Inc()
}

// RecordForward implements relay.InboundMetrics.
func (m *Metrics) RecordForward(status string) {
	m.RepliesForwarded.WithLabelValues(status).Inc()
}

// IncGoroutineCrash implements relay.PanicRecorder. Used by GoSafe
// to count recovered panics by named goroutine.
func (m *Metrics) IncGoroutineCrash(name string) {
	m.GoroutineCrashes.WithLabelValues(name).Inc()
}

// IncBusyError implements relaystore.BusyRecorder. Counts SQLITE_BUSY
// errors that escape the busy_timeout PRAGMA at hot-path writers.
func (m *Metrics) IncBusyError(op string) {
	m.SQLiteBusyErrors.WithLabelValues(op).Inc()
}

// IncColdCacheDecision implements relay.ColdCacheRecorder. Counts
// fail-open vs fail-closed enforcer decisions when Osprey is
// unreachable AND the labelcheck cache has no entry for the DID.
func (m *Metrics) IncColdCacheDecision(decision string) {
	m.OspreyColdCacheDecisions.WithLabelValues(decision).Inc()
}

// IncMemberHashHit / IncMemberHashNegHit / IncMemberHashMiss /
// IncMemberHashRebuild / IncMemberHashRebuildSkip / SetMemberHashSize
// implement relay.MemberHashMetrics on *Metrics so the inbound member-hash
// cache can record without needing a separate adapter type.
func (m *Metrics) IncMemberHashHit()         { m.MemberHashLookups.WithLabelValues("hit").Inc() }
func (m *Metrics) IncMemberHashNegHit()      { m.MemberHashLookups.WithLabelValues("neg_hit").Inc() }
func (m *Metrics) IncMemberHashMiss()        { m.MemberHashLookups.WithLabelValues("miss").Inc() }
func (m *Metrics) IncMemberHashRebuild()     { m.MemberHashRebuilds.WithLabelValues("ran").Inc() }
func (m *Metrics) IncMemberHashRebuildSkip() { m.MemberHashRebuilds.WithLabelValues("skipped").Inc() }
func (m *Metrics) SetMemberHashSize(positive, negative int) {
	m.MemberHashCacheSize.WithLabelValues("positive").Set(float64(positive))
	m.MemberHashCacheSize.WithLabelValues("negative").Set(float64(negative))
}

// SetSQLiteStats updates the SQLite pool gauges from a snapshot
// taken via relaystore.Store.SampleStats(). Decoupled from
// *sql.DB so the metrics package doesn't take a database/sql
// dependency.
func (m *Metrics) SetSQLiteStats(open, inUse, idle int, waitCount int64, waitDurationSec float64) {
	m.SQLiteOpenConnections.Set(float64(open))
	m.SQLiteInUse.Set(float64(inUse))
	m.SQLiteIdle.Set(float64(idle))
	m.SQLiteWaitCount.Set(float64(waitCount))
	m.SQLiteWaitDurationSec.Set(waitDurationSec)
}

// RecordRejected implements relay.InboundMetrics.
func (m *Metrics) RecordRejected(reason string) {
	m.InboundRejected.WithLabelValues(reason).Inc()
}

func (m *Metrics) RecordInboxRecipientLookup(outcome string) {
	if m.InboxRecipientLookups != nil {
		m.InboxRecipientLookups.WithLabelValues(outcome).Inc()
	}
}

// RecordFBLRecipientResolution implements relay.InboundMetrics.
func (m *Metrics) RecordFBLRecipientResolution(result string) {
	m.FBLRecipientResolution.WithLabelValues(result).Inc()
}

// RecordSuppression implements relay.InboundMetrics.
func (m *Metrics) RecordSuppression(source string) {
	m.SuppressionsRecorded.WithLabelValues(source).Inc()
}

// EmitterMetricsAdapter bridges relay.Metrics to the osprey.EmitterMetrics interface.
type EmitterMetricsAdapter struct {
	Emitted    *prometheus.CounterVec // event_type
	Failed     *prometheus.CounterVec // event_type
	Spooled    *prometheus.CounterVec // event_type — fired when an event lands in the on-disk DLQ
	Replayed   *prometheus.CounterVec // event_type — fired when a spooled event finally reaches the broker
	Dropped    *prometheus.CounterVec // reason — fired on permanent loss (overflow, corrupt)
	SpoolDepth prometheus.Gauge       // current spool size
}

func (a *EmitterMetricsAdapter) IncEmitted(eventType string) {
	a.Emitted.WithLabelValues(eventType).Inc()
}

func (a *EmitterMetricsAdapter) IncFailed(eventType string) {
	a.Failed.WithLabelValues(eventType).Inc()
}

func (a *EmitterMetricsAdapter) IncSpooled(eventType string) {
	if a.Spooled != nil {
		a.Spooled.WithLabelValues(eventType).Inc()
	}
}

func (a *EmitterMetricsAdapter) IncReplayed(eventType string) {
	if a.Replayed != nil {
		a.Replayed.WithLabelValues(eventType).Inc()
	}
}

func (a *EmitterMetricsAdapter) IncDropped(reason string) {
	if a.Dropped != nil {
		a.Dropped.WithLabelValues(reason).Inc()
	}
}

func (a *EmitterMetricsAdapter) SetSpoolDepth(n int) {
	if a.SpoolDepth != nil {
		a.SpoolDepth.Set(float64(n))
	}
}

// HTTPMiddleware wraps an http.Handler to record request count and duration.
func (m *Metrics) HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)

		host := normalizeMetricsHost(r.Host)
		path := collapseRoute(r.URL.Path)
		status := fmt.Sprintf("%d", rw.status)

		m.HTTPRequestsTotal.WithLabelValues(host, r.Method, path, status).Inc()
		m.HTTPRequestDuration.WithLabelValues(host, r.Method, path).Observe(time.Since(start).Seconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

func normalizeMetricsHost(h string) string {
	h = strings.ToLower(h)
	if i := strings.LastIndex(h, ":"); i != -1 {
		return h[:i]
	}
	return h
}

// collapseRoute maps request paths to a small, fixed set of named
// "feature" buckets for the atmos_http_requests_total{path} label.
//
// Two competing constraints:
//   - Cardinality must stay bounded — the label feeds VictoriaMetrics,
//     so it can never be a raw per-request path. Every return value here
//     is a member of a fixed allowlist (pinned by
//     TestCollapseRoute_BoundedCardinality).
//   - It must be granular enough to drive the product feature-usage
//     dashboard. Before this taxonomy, the high-traffic
//     account / domains / docs / API surfaces all collapsed into
//     "/other", so "which features do people use" was unanswerable.
//
// Boundary care: every prefix match is anchored on a trailing slash (or
// an exact-match arm) so near-misses like /accountfoo, /doc, /apiv1 fall
// through to /other rather than leaking into a feature bucket.
func collapseRoute(path string) string {
	switch {
	case path == "/" || path == "":
		return "/"
	case path == "/enroll" || path == "/enroll/":
		return "/enroll"
	case strings.HasPrefix(path, "/enroll/"):
		return "/enroll/*"
	case strings.HasPrefix(path, "/u/"):
		return "/u/*"
	case path == "/healthz":
		return "/healthz"
	case path == "/verify-email":
		return "/verify-email"
	case path == "/.well-known/atproto-oauth-client-metadata.json":
		return "/.well-known/atproto-oauth-client-metadata.json"
	case strings.HasPrefix(path, "/.well-known/"):
		return "/.well-known/*"
	case path == "/metrics":
		return "/metrics"
	case path == "/robots.txt":
		return "/robots.txt"
	case path == "/favicon.ico":
		return "/favicon.ico"

	// Programmatic API — matched before the UI account pages so that
	// /api/v1/account/* counts as API usage, not account-page usage.
	case strings.HasPrefix(path, "/api/v1/"):
		return "/api/v1/*"

	// Account sub-features: most specific prefixes first. Domains, API
	// keys, webhooks and settings each get their own bucket; everything
	// else under /account folds into /account/*.
	case path == "/account/domains" || strings.HasPrefix(path, "/account/domains/"):
		return "/account/domains/*"
	case path == "/account/api-keys" || strings.HasPrefix(path, "/account/api-keys/"):
		return "/account/api-keys/*"
	case path == "/account/webhooks" || strings.HasPrefix(path, "/account/webhooks/"):
		return "/account/webhooks/*"
	case strings.HasPrefix(path, "/account/settings/"):
		return "/account/settings/*"
	case path == "/account" || strings.HasPrefix(path, "/account/"):
		return "/account/*"

	// Documentation.
	case path == "/docs":
		return "/docs"
	case strings.HasPrefix(path, "/docs/"):
		return "/docs/*"

	// Operator admin console — single bucket, kept separate from
	// member-facing surfaces.
	case strings.HasPrefix(path, "/admin/"):
		return "/admin/*"

	// Static marketing/info pages.
	case path == "/about":
		return "/about"
	case path == "/aup":
		return "/aup"

	default:
		return "/other"
	}
}
