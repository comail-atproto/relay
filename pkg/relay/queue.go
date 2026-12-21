// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/mail"
	"net/smtp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// Tunables that previously appeared as bare literals scattered through
// the queue. Pulling them up to named constants makes the operational
// behavior obvious from the top of the file and keeps duplicated values
// in sync (e.g. the dialer timeout used to live both in NewQueue's
// default DialMX and in deliverMessage's fallback closure).
const (
	// queueHousekeepingInterval is how long Run() waits between
	// housekeeping ticks when nothing has been Enqueue'd. Drives the
	// retry sweep — a lower value retries deferred entries sooner at
	// the cost of busier loops; a higher one delays recovery after a
	// transient remote MTA outage. 30s is the historical value.
	queueHousekeepingInterval = 30 * time.Second

	// defaultMXDialTimeout caps the TCP connect to a single MX host.
	// Production never overrides this; tests inject their own dialer
	// via QueueConfig.DialMX, so this only governs the production
	// default closure in NewQueue and deliverMessage.
	defaultMXDialTimeout = 30 * time.Second

	// defaultDeliveryTimeout caps the entire deliver-to-MX cycle for
	// a single recipient (DNS + dial + EHLO + STARTTLS + MAIL/RCPT/DATA).
	// Crosses TCP and TLS handshakes so it has to be generous; 2m is
	// long enough for high-latency providers but short enough that a
	// hung deliver can't permanently wedge a worker slot.
	defaultDeliveryTimeout = 2 * time.Minute
)

// UndoSend and CancelScheduled can remove a queued entry until a delivery
// worker claims it.
var (
	// ErrAlreadySent is returned when the entry is no longer in the
	// in-memory queue — it has either been released to a delivery worker
	// or already reached a terminal state (sent/bounced). The caller
	// cannot undo or cancel it; the message has left the relay's control.
	ErrAlreadySent = errors.New("relay: message already released or delivered")
	// ErrNotOwner is returned when the requesting member does not own the
	// queued entry. Cancellation/undo is member-scoped: a member may only
	// cancel their own queued message, never another member's.
	ErrNotOwner = errors.New("relay: queued message belongs to another member")
	// ErrQueueFull is returned when the delivery queue has no room for a
	// batch. Callers treat it as a retryable pre-queue rejection: no message
	// was accepted, so reserved quota is refunded.
	ErrQueueFull = errors.New("delivery queue full")
)

// QueueEntry represents a message waiting for delivery.
type QueueEntry struct {
	inboxPDS   bool // Set only for an authenticated synchronous Inbox delivery.
	inboxAlias bool // Set only with inboxPDS, for an alias sender that Inbox authorized.
	// localDeliver is set only with inboxPDS. It writes to an Inbox mailbox
	// without SMTP, or reports false to leave the recipient on SMTP.
	localDeliver func(context.Context, *QueueEntry) (DeliveryResult, bool)
	PDSDomain    *PDSDeliveryDomain `json:"-"`

	ID        int64
	From      string // envelope sender (VERP Return-Path)
	To        Recipient
	Data      []byte   // fully signed message
	DSNNotify []string // used only for synchronous PDS delivery
	Attempts  int
	NextRetry time.Time
	MemberDID string
	// SenderDomain is the authenticated RFC 5322 From domain selected by the
	// member. It is distinct from From, which is the relay-owned VERP envelope
	// sender, and is persisted so delayed/retried delivery can re-authorize the
	// same member-domain pair immediately before release.
	SenderDomain string
	// Inbox signing claims apply only to synchronous Inbox alias delivery.
	InboxSigningClaim    string `json:",omitempty"`
	InboxSigningSelector string `json:",omitempty"`

	// ScheduledFor is the earliest wall-clock time at which the message
	// may be released for scheduled delivery. Zero means the message is
	// eligible immediately, preserving the pre-#1365 behavior of every
	// legacy spool file (which omits the field entirely and decodes as
	// zero). processReady will not hand a scheduled entry to a delivery
	// worker until now >= ScheduledFor.
	ScheduledFor time.Time

	// HoldUntil is the undo-send window: when set, the
	// entry sits unreleased until now >= HoldUntil so the member can
	// cancel via UndoSend before it ever leaves the relay. Zero means
	// "no undo hold" (immediate eligibility, subject to ScheduledFor).
	// Stamped by Enqueue when QueueConfig.UndoSendWindow > 0.
	HoldUntil time.Time

	// HeldProvider is set while a provider circuit breaker has locally
	// deferred this entry. It is persisted in the spool so an operator release
	// can wake only the affected provider after a restart.
	HeldProvider string
}

// DeliveryResult is returned after a delivery attempt.
type DeliveryResult struct {
	EntryID   int64
	MemberDID string
	Recipient string // envelope recipient address
	Status    string // Includes sent, bounced, deferred, delivery_uncertain and local policy results.
	SMTPCode  int
	Error     string
	// Provider and ProviderReason come from a closed classifier vocabulary so
	// they are safe as low-cardinality metric labels.
	Provider       string
	ProviderReason string
	// ProviderHoldID identifies the active incident that prevented this
	// delivery. ProviderProbeHoldID identifies the incident whose one-message
	// probe allowance was consumed for this attempt.
	ProviderHoldID      int64
	ProviderProbeHoldID int64
	// TLSOutcome is the TLS disposition of the last MX attempt — one of
	// the tlsOutcome* constants ("verified", "unverified",
	// "handshake_failed", "not_offered"), or "" when the attempt failed
	// before the STARTTLS decision (dial/EHLO error) or the deliver
	// path was faked out by a test seam. Recorded into
	// atmosphere_relay_delivery_tls_total by the queue worker.
	TLSOutcome string
	retryStage string // Fixed stage for a temporary delivery failure.
	// LocalReceipt is the digest of a verified Inbox receipt. It marks a
	// "sent" result that skipped SMTP and so has no SMTP code.
	LocalReceipt string
}

// DeliveryStatusUndeliverable is a terminal local classification for a
// recipient domain that explicitly accepts no mail (RFC 7505 null MX). It is
// deliberately distinct from a receiver bounce and is excluded from sender
// reputation accounting.
const DeliveryStatusUndeliverable = "undeliverable"

// DeliveryStatusUncertain means DATA may have been accepted, but no final
// reply arrived. Retain the spool for review; neither retry nor count a bounce.
const DeliveryStatusUncertain = "delivery_uncertain"

var errDeliveryUncertain = errors.New("SMTP acceptance unknown")

// DeliveryStatusProviderBlocked is a terminal receiver response that
// explicitly blocks Comail's shared egress IP/network. It is an operator-level
// deliverability incident, not evidence about the submitting member, and is
// therefore excluded from member bounce reputation and auto-pause decisions.
const DeliveryStatusProviderBlocked = "provider_blocked"

// DeliveryStatusProviderHeld is a non-terminal deferral when a provider hold
// prevents normal delivery or its state cannot be checked.
const DeliveryStatusProviderHeld = "provider_held"

// DeliveryStatusProviderHoldExpired is the terminal local result after a held
// entry consumes the ordinary bounded retry budget. It is not a member bounce.
const DeliveryStatusProviderHoldExpired = "provider_hold_expired"

// DeliveryStatusAuthorizationDeferred is a non-terminal local deferral: the
// relay could not establish current sender authorization and opened no SMTP
// connection. DeliveryStatusAuthorizationBlocked is terminal after a
// definitive revocation or the bounded retry budget is exhausted. Neither is
// recipient feedback and neither may enter sender bounce reputation.
const (
	DeliveryStatusAuthorizationDeferred = "authorization_deferred"
	DeliveryStatusAuthorizationBlocked  = "authorization_blocked"
)

const ProviderHoldReasonStoreUnavailable = "hold_store_unavailable"

// ProviderHoldGate is implemented by relaystore.Store. Keeping the seam as
// primitives avoids importing storage models into the delivery engine and
// makes the zero-outbound behavior straightforward to unit test.
type ProviderHoldGate interface {
	CheckProviderDeliveryHold(ctx context.Context, provider string) (holdID int64, held, probe bool, reason string, err error)
	RecordProviderDeliveryProbeResult(ctx context.Context, holdID int64, status string, smtpCode int) error
}

// OnDeliveryFunc is called after each delivery attempt.
type OnDeliveryFunc func(result DeliveryResult)

// DeliverFunc is the per-entry delivery dispatcher. Production wires
// this to the package-internal deliverMessage (real MX lookup + SMTP);
// integration tests inject a fake that records the entry without
// touching the network. The relayDomain is forwarded so the real path
// can use it as the EHLO hostname per RFC 5321 §4.1.1.1.
//
// Default (when QueueConfig.DeliverFunc is nil): the existing
// deliverMessage call. Setting a non-nil value swaps it out — any
// production caller that doesn't set the field keeps the original
// behavior. See queue_deliver_inject_test.go for the test pattern.
type DeliverFunc func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult

// ReleaseAuthorizer revalidates member-owned authorization at the last point
// before an entry leaves the relay. Operator/internal entries may return nil.
type ReleaseAuthorizer func(ctx context.Context, entry *QueueEntry) error

// ErrSendingPaused holds queued mail without consuming its retry budget.
var ErrSendingPaused = errors.New("relay: sender is temporarily paused by an operator")

// ReleaseAuthorizationError gives the queue stable retry semantics without
// coupling the delivery package to account, label, or domain-control types.
type ReleaseAuthorizationError struct {
	Temporary bool
	Reason    string
	Err       error
}

func (e *ReleaseAuthorizationError) Error() string {
	if e == nil {
		return "release authorization failed"
	}
	if e.Err != nil {
		return e.Reason + ": " + e.Err.Error()
	}
	return e.Reason
}

func (e *ReleaseAuthorizationError) Unwrap() error { return e.Err }

// Queue manages outbound message delivery with retries.
type Queue struct {
	mu        sync.Mutex
	entries   []*QueueEntry
	admitting int
	notify    chan struct{}

	onDelivery        OnDeliveryFunc
	deliverFunc       DeliverFunc
	pdsDeliverFunc    DeliverFunc
	releaseAuthorizer ReleaseAuthorizer
	spool             *Spool   // optional — if set, messages are persisted to disk
	relayDomain       string   // EHLO hostname (e.g. "atmos.email")
	metrics           *Metrics // optional — nil-safe

	maxRetries      int
	maxSize         int // 0 = unlimited
	retryBackoffs   []time.Duration
	workers         int
	deliveryTimeout time.Duration
	undoSendWindow  time.Duration // 0 = no undo hold
}

// QueueConfig holds configurable delivery queue settings.
type QueueConfig struct {
	MaxRetries      int             // default 5
	RetryBackoffs   []time.Duration // default [1m, 5m, 15m, 30m, 1h]
	MaxSize         int             // 0 = unlimited
	RelayDomain     string          // EHLO hostname for outbound delivery (e.g. "atmos.email")
	Workers         int             // concurrent delivery workers (default 5)
	DeliveryTimeout time.Duration   // per-delivery timeout (default 2m)
	// DeliverFunc, when non-nil, overrides the default per-entry
	// delivery dispatcher. Production leaves this nil — the queue
	// falls back to the package-internal deliverMessage which does
	// real MX lookup + SMTP. Integration tests inject a fake that
	// records the entry and returns a synthetic DeliveryResult so
	// the test doesn't have to mock DNS or run a fake SMTP server
	// at the edge of the queue worker (installment 4).
	DeliverFunc DeliverFunc
	// ReleaseAuthorizer, when non-nil, runs before every initial, scheduled,
	// retried, and crash-reloaded delivery attempt. A temporary typed error
	// defers locally; a permanent typed error terminates without contacting MX.
	ReleaseAuthorizer ReleaseAuthorizer
	// LookupMX, when non-nil, replaces the default
	// net.DefaultResolver.LookupMX call inside the production deliver
	// path. Production leaves this nil. Tests inject a resolver that
	// returns a fixed MX (e.g. "test.local") so the deliver path can
	// be exercised against a fake MTA without real DNS.
	LookupMX func(ctx context.Context, domain string) ([]*net.MX, error)
	// DialMX, when non-nil, replaces the default tcp dialer that
	// connects to "<mxHost>:25" inside deliverToMX. Production leaves
	// this nil. Tests inject a dialer that returns a connection to a
	// fake MTA on a random local port regardless of the requested
	// mxHost. Pair with LookupMX to exercise the real deliverMessage
	// path against a fake server.
	DialMX func(ctx context.Context, mxHost string) (net.Conn, error)

	// ProviderHoldGate prevents SMTP connections to providers with an active
	// durable circuit breaker. Nil disables the gate (tests/standalone users).
	ProviderHoldGate ProviderHoldGate

	// UndoSendWindow, when > 0, enables undo-send:
	// Enqueue stamps HoldUntil = now + UndoSendWindow on every entry,
	// so the message sits unreleased for that long and the member can
	// cancel it via UndoSend before it ever reaches a delivery worker.
	// Zero (the default) disables the hold entirely — entries are
	// eligible for delivery immediately (subject to ScheduledFor).
	UndoSendWindow time.Duration
}

// DefaultQueueConfig returns sensible defaults for the delivery queue.
func DefaultQueueConfig() QueueConfig {
	return QueueConfig{
		MaxRetries: 5,
		RetryBackoffs: []time.Duration{
			1 * time.Minute,
			5 * time.Minute,
			15 * time.Minute,
			30 * time.Minute,
			1 * time.Hour,
		},
		MaxSize:         10000,
		Workers:         5,
		DeliveryTimeout: defaultDeliveryTimeout,
	}
}

// NewQueue creates a delivery queue with the given config.
func NewQueue(onDelivery OnDeliveryFunc, cfg QueueConfig) *Queue {
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 5
	}
	if len(cfg.RetryBackoffs) == 0 {
		cfg.RetryBackoffs = DefaultQueueConfig().RetryBackoffs
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 5
	}
	timeout := cfg.DeliveryTimeout
	if timeout <= 0 {
		timeout = defaultDeliveryTimeout
	}
	// Resolve MX lookup + dialer to the production defaults when the
	// caller didn't override them. Tests inject these to redirect the
	// real deliver path at a fake MTA.
	lookupMX := cfg.LookupMX
	if lookupMX == nil {
		lookupMX = lookupDeliveryMX
	}
	dialMX := cfg.DialMX
	if dialMX == nil {
		dialMX = dialPublicMX
	}
	// Default DeliverFunc is the production deliver path with the
	// resolved MX lookup + dialer baked in. Tests can still bypass
	// the whole thing by setting cfg.DeliverFunc directly.
	deliverFn := cfg.DeliverFunc
	if deliverFn == nil {
		deliverFn = func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
			return deliverMessageWithProviderHolds(ctx, entry, relayDomain, lookupMX, dialMX, cfg.ProviderHoldGate)
		}
	}
	return &Queue{
		notify:      make(chan struct{}, 1),
		onDelivery:  onDelivery,
		deliverFunc: deliverFn,
		pdsDeliverFunc: func(ctx context.Context, entry *QueueEntry, domain string) DeliveryResult {
			return deliverPDSMessageWith(ctx, entry, domain, lookupMX, dialMX, cfg.ProviderHoldGate)
		},
		releaseAuthorizer: cfg.ReleaseAuthorizer,
		relayDomain:       cfg.RelayDomain,
		maxRetries:        cfg.MaxRetries,
		maxSize:           cfg.MaxSize,
		retryBackoffs:     cfg.RetryBackoffs,
		workers:           workers,
		deliveryTimeout:   timeout,
		undoSendWindow:    cfg.UndoSendWindow,
	}
}

// IsInboxPDS identifies a synchronous mailbox send to the final release checker.
func (e *QueueEntry) IsInboxPDS() bool { return e.inboxPDS }

// DeliverInboxPDS never adds this in-memory authorization mode to the spool.
func (q *Queue) DeliverInboxPDS(ctx context.Context, entry *QueueEntry) DeliveryResult {
	copy := *entry
	copy.inboxPDS = true
	return q.DeliverPDS(ctx, &copy)
}

// IsInboxAlias identifies a synchronous Inbox send from an authorized alias sender.
func (e *QueueEntry) IsInboxAlias() bool { return e.inboxAlias }

// DeliverInboxAliasPDS is DeliverInboxPDS for an alias sender that Inbox
// authorized. The mark stays in memory and never reaches the spool.
func (q *Queue) DeliverInboxAliasPDS(ctx context.Context, entry *QueueEntry) DeliveryResult {
	copy := *entry
	copy.inboxPDS = true
	copy.inboxAlias = true
	return q.DeliverPDS(ctx, &copy)
}

// DeliverInboxLocalPDS is DeliverInboxPDS for a recipient that may be another
// Inbox mailbox. After the same release check, local runs in place of the MX
// lookup and SMTP session. When local reports false, SMTP delivers as usual.
func (q *Queue) DeliverInboxLocalPDS(ctx context.Context, entry *QueueEntry, local func(context.Context, *QueueEntry) (DeliveryResult, bool)) DeliveryResult {
	copy := *entry
	copy.localDeliver = local
	return q.DeliverInboxPDS(ctx, &copy)
}

// DeliverPDS makes one synchronous delivery without placing the message in the spool.
func (q *Queue) DeliverPDS(ctx context.Context, entry *QueueEntry) DeliveryResult {
	started := time.Now()
	result := DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email}
	defer func() {
		stage := result.retryStage
		switch result.Status {
		case DeliveryStatusAuthorizationDeferred:
			stage = "authorization"
		case DeliveryStatusProviderHeld:
			stage = "provider_hold"
		case "deferred":
			if stage == "" {
				stage = "unknown"
			}
		default:
			return
		}
		log.Printf("delivery.pds_retry: stage=%s smtp_code=%d elapsed_ms=%d", stage, result.SMTPCode, time.Since(started).Milliseconds())
	}()
	if entry.MemberDID == "" || q.releaseAuthorizer == nil {
		result.Status = DeliveryStatusAuthorizationDeferred
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, q.deliveryTimeout)
	defer cancel()
	if err := q.releaseAuthorizer(ctx, entry); err != nil {
		result.Status = DeliveryStatusAuthorizationDeferred
		var authErr *ReleaseAuthorizationError
		if errors.As(err, &authErr) && !authErr.Temporary {
			result.Status = DeliveryStatusAuthorizationBlocked
			if q.onDelivery != nil {
				q.onDelivery(result)
			}
		}
		return result
	}
	handled := false
	if entry.localDeliver != nil {
		if result, handled = entry.localDeliver(ctx, entry); handled && result.Status == "deferred" {
			result.retryStage = "local_delivery"
		}
	}
	if !handled {
		result = q.pdsDeliverFunc(ctx, entry, q.relayDomain)
	}
	result.Error = loghash.ScrubAddresses(result.Error)
	if q.onDelivery != nil {
		switch result.Status {
		case "sent", "bounced", DeliveryStatusUndeliverable, DeliveryStatusProviderBlocked, DeliveryStatusAuthorizationBlocked:
			q.onDelivery(result)
		}
	}
	return result
}

func (q *Queue) ReadyForPDS() bool {
	return q != nil && q.releaseAuthorizer != nil && q.pdsDeliverFunc != nil
}

// Enqueue adds a message to the delivery queue.
// Returns an error if the queue is at max capacity or the spool write fails.
// The spool write happens first so the message is durable before we return success.
func (q *Queue) Enqueue(entry *QueueEntry) error {
	// Persist to spool BEFORE adding to in-memory queue. If we crash between
	// spool write and memory append, LoadSpool recovers the message on restart.
	// If spool write fails, we return an error so the SMTP session can 4xx.
	if q.spool != nil {
		if err := q.spool.Write(entry); err != nil {
			return fmt.Errorf("spool write: %w", err)
		}
	}

	q.mu.Lock()
	if !q.hasCapacityLocked(1) {
		q.mu.Unlock()
		// Remove the spool file we just wrote — the SMTP session will get a 4xx
		// and the client will retry. If we leave the spool file, it gets reloaded
		// on restart AND the client retries, causing duplicate delivery.
		if q.spool != nil {
			q.spool.Remove(entry.ID)
		}
		return fmt.Errorf("%w (%d messages)", ErrQueueFull, q.maxSize)
	}
	entry.NextRetry = time.Now()
	// Undo-send window: when configured, hold the
	// entry briefly so the member can UndoSend before it's released to
	// a delivery worker. Zero undoSendWindow leaves HoldUntil at its
	// zero value (no hold) — preserves the pre-#1366 immediate-release
	// behavior for every caller that doesn't opt in.
	if q.undoSendWindow > 0 && entry.HoldUntil.IsZero() {
		entry.HoldUntil = time.Now().Add(q.undoSendWindow)
	}
	q.entries = append(q.entries, entry)
	q.updateDepthLocked()
	q.mu.Unlock()

	// Non-blocking notify
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return nil
}

// SetSpool attaches a spool for crash-safe message persistence.
// Must be called before Run or Enqueue.
func (q *Queue) SetSpool(sp *Spool) {
	q.spool = sp
	if q.metrics != nil {
		q.metrics.reviewSpool = sp
	}
}

// SetReleaseAuthorizer installs the final member-authorization gate. Callers
// must configure it before Run starts; production does so after constructing
// the DID resolver and before any delivery worker is launched.
func (q *Queue) SetReleaseAuthorizer(authorizer ReleaseAuthorizer) {
	q.releaseAuthorizer = authorizer
}

// UndoSend cancels a queued message before it is released to a delivery
// worker. It removes the entry from the
// in-memory queue AND deletes its spool file, so the message is never
// delivered and is not recoverable on restart.
//
// id is scoped to memberDID: a member may only undo their own queued
// message; canceling another member's entry returns ErrNotOwner. If the
// entry is no longer in the in-memory queue it has already been released
// to a delivery worker (or reached a terminal state), and UndoSend
// returns ErrAlreadySent — by then the message is out of the relay's
// control and cannot be unsent.
//
// Concurrency: the in-memory lookup + removal is atomic under q.mu, which
// is the same lock processReady holds while popping entries. If
// processReady pops the entry first, UndoSend won't find it (→
// ErrAlreadySent). If UndoSend removes it first, processReady won't see
// it. There is no window in which both deliver and undo the same entry.
// The spool removal happens after the in-memory removal so a concurrent
// reader can't re-resurrect the entry; a failure to remove the spool file
// is logged but not returned, since the in-memory cancellation is the
// load-bearing part (an orphaned spool file is reloaded on restart and
// would re-deliver — but that is strictly worse only if the crash also
// happened, so we log loudly for operator follow-up).
func (q *Queue) UndoSend(id int64, memberDID string) error {
	return q.cancelBeforeRelease(id, memberDID)
}

// CancelScheduled removes a scheduled-send entry (#1365) that has not
// yet reached its ScheduledFor time. Operationally identical to UndoSend
// — both remove a not-yet-released queued entry — exposed under a
// distinct name so the API surface mirrors the user-facing concepts
// (cancel a future send vs. undo a just-sent message). Same ownership
// and ErrAlreadySent semantics as UndoSend.
func (q *Queue) CancelScheduled(id int64, memberDID string) error {
	return q.cancelBeforeRelease(id, memberDID)
}

// cancelBeforeRelease is the shared core of UndoSend / CancelScheduled.
// See those methods for the contract.
func (q *Queue) cancelBeforeRelease(id int64, memberDID string) error {
	q.mu.Lock()
	idx := -1
	for i, e := range q.entries {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		// Not in the in-memory queue: either already released to a
		// delivery worker, already terminal, or never existed. In all
		// cases the message is not cancelable.
		q.mu.Unlock()
		return ErrAlreadySent
	}
	// Ownership check. Done only after confirming the entry exists; a
	// foreign member gets ErrNotOwner (not ErrAlreadySent) so the API
	// layer can map it to 403 rather than a misleading "already sent".
	if q.entries[idx].MemberDID != memberDID {
		q.mu.Unlock()
		return ErrNotOwner
	}
	// Remove from the in-memory queue (swap-remove preserves order only
	// weakly, which is fine — processReady sorts nothing and LoadSpool
	// re-sorts on restart).
	q.entries = append(q.entries[:idx], q.entries[idx+1:]...)
	q.updateDepthLocked()
	q.mu.Unlock()

	// Delete the spool file so a restart can't resurrect the message.
	// Logged on failure rather than returned: the in-memory cancel is
	// the load-bearing part, and an orphaned file only re-delivers if
	// the process also crashes before the next housekeeping sweep —
	// loud logging lets an operator reconcile the rare case.
	if q.spool != nil {
		if err := q.spool.Remove(id); err != nil {
			// The recipient address is member-controlled PII; log the id
			// only (the member DID is loghashed elsewhere if needed).
			log.Printf("undo.spool_remove_failed: id=%d error=%v", id, err)
		}
	}
	return nil
}

// SetMetrics attaches metrics before Run or metrics serving begins. Nil-safe.
func (q *Queue) SetMetrics(m *Metrics) {
	q.metrics = m
	if m != nil {
		m.reviewSpool = q.spool
	}
}

// LoadSpool reloads any messages from the spool directory into the queue.
// Call this once at startup, before Run.
//
// Pokes q.notify so the next Run loop picks the entries up immediately
// instead of waiting on the 30s housekeeping timer. Without this kick,
// every cold start delays processing of recovered messages by up to
// 30s — fine for normal restarts, painful when the spool is large and
// the operator just bounced the relay to clear an incident.
func (q *Queue) LoadSpool() (int, error) {
	defer q.restoreDeliveryReviewResults()
	if q.spool == nil {
		return 0, nil
	}
	entries, err := q.spool.LoadAll()
	if err != nil {
		return 0, err
	}
	q.mu.Lock()
	for _, e := range entries {
		e.NextRetry = time.Now()
		q.entries = append(q.entries, e)
	}
	q.updateDepthLocked()
	q.mu.Unlock()

	if len(entries) > 0 {
		// Non-blocking notify so reloaded entries are picked up by the
		// next Run iteration rather than the 30s timer.
		select {
		case q.notify <- struct{}{}:
		default:
		}
	}

	return len(entries), nil
}

// Depth returns the current queue depth.
func (q *Queue) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.entries)
}

// HasCapacity returns true if the queue can accept n more entries.
// Returns true if maxSize is 0 (unlimited).
func (q *Queue) HasCapacity(n int) bool {
	if q.maxSize == 0 {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.hasCapacityLocked(n)
}

func (q *Queue) hasCapacityLocked(n int) bool {
	return q.maxSize == 0 || len(q.entries)+q.admitting+n <= q.maxSize
}

// WakeProvider makes locally held entries for provider immediately eligible
// for another queue sweep. Probe and release actions call this so operators do
// not wait for the current backoff to elapse. Other providers are untouched.
func (q *Queue) WakeProvider(provider string) int {
	provider = strings.ToLower(strings.TrimSpace(provider))
	now := time.Now()
	woken := 0
	q.mu.Lock()
	for _, entry := range q.entries {
		if entry.HeldProvider == provider {
			entry.NextRetry = now
			woken++
			// Keep the queue lock through the durable update. Otherwise a
			// housekeeping sweep can pop and deliver this entry after unlock,
			// then this write can recreate a stale spool file after delivery.
			if q.spool != nil {
				if err := q.spool.Write(entry); err != nil {
					log.Printf("spool.provider_wake_update: id=%d provider=%s error=%v", entry.ID, provider, err)
				}
			}
		}
	}
	q.mu.Unlock()
	if woken > 0 {
		select {
		case q.notify <- struct{}{}:
		default:
		}
	}
	return woken
}

// HeldDepth returns the number of currently queued entries locally deferred
// by provider's circuit breaker. Durable totals and history live in relaystore;
// this is the live queue snapshot shown to operators.
func (q *Queue) HeldDepth(provider string) int {
	provider = strings.ToLower(strings.TrimSpace(provider))
	q.mu.Lock()
	defer q.mu.Unlock()
	count := 0
	for _, entry := range q.entries {
		if entry.HeldProvider == provider {
			count++
		}
	}
	return count
}

// Run claims a ready recipient whenever a worker is free. The ticker wakes
// scheduled and deferred mail even when no new submissions arrive.
func (q *Queue) Run(ctx context.Context) error {
	ticker := time.NewTicker(queueHousekeepingInterval)
	defer ticker.Stop()
	finished := make(chan struct{}, q.workers)
	active := 0
	defer func() {
		for active > 0 {
			<-finished
			active--
		}
	}()

	var lastSender string
	for ctx.Err() == nil {
		for active < q.workers && ctx.Err() == nil {
			entry := q.takeReady(time.Now(), lastSender)
			if entry == nil {
				break
			}
			lastSender = entry.MemberDID
			active++
			go func() {
				q.deliver(ctx, entry)
				finished <- struct{}{}
			}()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-finished:
			active--
		case <-q.notify:
		case <-ticker.C:
		}
	}
	return ctx.Err()
}

// takeReady rotates through eligible senders in DID order. Within one sender,
// the first eligible entry wins. Only the claimed recipient leaves the queue.
func (q *Queue) takeReady(now time.Time, lastSender string) *QueueEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	first, next := -1, -1
	for i, e := range q.entries {
		if e.NextRetry.After(now) || e.ScheduledFor.After(now) || e.HoldUntil.After(now) {
			continue
		}
		if first < 0 || e.MemberDID < q.entries[first].MemberDID {
			first = i
		}
		if e.MemberDID > lastSender && (next < 0 || e.MemberDID < q.entries[next].MemberDID) {
			next = i
		}
	}
	if next < 0 {
		next = first
	}
	if next < 0 {
		return nil
	}
	entry := q.entries[next]
	q.entries = slices.Delete(q.entries, next, next+1)
	q.updateDepthLocked()
	return entry
}

func (q *Queue) updateDepthLocked() {
	if q.metrics != nil {
		q.metrics.DeliveryQueueDepth.Set(float64(len(q.entries)))
	}
}

func (q *Queue) deliver(ctx context.Context, entry *QueueEntry) {
	deliverCtx, cancel := context.WithTimeout(ctx, q.deliveryTimeout)
	defer cancel()
	var authorizationErr error
	if q.releaseAuthorizer != nil && entry.MemberDID != "" {
		authorizationErr = q.releaseAuthorizer(deliverCtx, entry)
	}
	if errors.Is(authorizationErr, ErrSendingPaused) {
		// Leave the spool's ready file in place. Restart can retry it without
		// mistaking an operator hold for an uncertain SMTP attempt.
		q.mu.Lock()
		entry.NextRetry = time.Now().Add(q.retryBackoffs[0])
		q.entries = append(q.entries, entry)
		q.updateDepthLocked()
		q.mu.Unlock()
		return
	}
	if q.spool != nil {
		file, err := q.spool.beginAttempt(entry.ID)
		if err != nil {
			log.Printf("spool.begin_attempt: id=%d error=%v", entry.ID, err)
			return // Never send without a durable record of the attempt.
		}
		defer file.Close()
	}
	var result DeliveryResult
	if authorizationErr != nil {
		var authErr *ReleaseAuthorizationError
		temporary := true
		reason := "authorization_unavailable"
		if errors.As(authorizationErr, &authErr) {
			temporary = authErr.Temporary
			if authErr.Reason != "" {
				reason = authErr.Reason
			}
		}
		status := DeliveryStatusAuthorizationBlocked
		if temporary {
			status = DeliveryStatusAuthorizationDeferred
		}
		result = DeliveryResult{
			EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email,
			Status: status, Error: reason,
		}
	} else {
		result = q.deliverFunc(deliverCtx, entry, q.relayDomain)
	}
	entry.Attempts++

	if q.metrics != nil {
		q.metrics.DeliveryAttempts.WithLabelValues(result.Status).Inc()
		// TLS disposition of the attempt. "" means the
		// attempt never reached the STARTTLS decision (dial/EHLO error)
		// or a test seam bypassed the real deliver path — nothing to
		// record for those.
		if result.TLSOutcome != "" {
			q.metrics.DeliveryTLS.WithLabelValues(result.TLSOutcome).Inc()
		}
	}

	// Scrub any email-address-shaped tokens out of the remote error
	// string at ingest. A remote MX's 5xx rejection
	// text frequently echoes the full recipient address (e.g. "550
	// 5.1.1 <alice@example.com> user unknown"); without scrubbing,
	// that address is stored verbatim in delivery.result and
	// re-surfaces in every downstream consumer — feedback_events
	// .details, warmup-send status rows, webhook payloads, and these
	// log lines. Each token is replaced with its Recipient form
	// (h<8 hex>@<domain>) so operators can still correlate while the
	// raw identity does not land in storage.
	result.Error = loghash.ScrubAddresses(result.Error)

	// Redact recipient addresses in delivery logs. The local-part becomes
	// an HMAC prefix while the
	// domain is preserved verbatim, so operators can still debug
	// delivery to a specific receiver class without journald carrying
	// plaintext PII of who the member sent to.
	toRedacted := loghash.Recipient(entry.To.Email)

	switch result.Status {
	case DeliveryStatusUncertain:
		log.Printf("delivery.result: message_id=%d to=%s status=delivery_uncertain error=%s", entry.ID, toRedacted, result.Error)
		if q.onDelivery != nil {
			q.onDelivery(result)
		}
		return // Keep the .uncertain file, including the message body.
	case "sent":
		log.Printf("delivery.result: message_id=%d to=%s status=sent smtp_code=%d", entry.ID, toRedacted, result.SMTPCode)
		if q.metrics != nil {
			q.metrics.MessagesSent.Inc()
		}
	case "bounced":
		log.Printf("delivery.result: message_id=%d to=%s status=bounced smtp_code=%d error=%s", entry.ID, toRedacted, result.SMTPCode, result.Error)
	case DeliveryStatusUndeliverable:
		log.Printf("delivery.result: message_id=%d to=%s status=undeliverable smtp_code=%d error=%s", entry.ID, toRedacted, result.SMTPCode, result.Error) // pii-ok: toRedacted was produced by loghash.Recipient above
	case DeliveryStatusProviderBlocked:
		log.Printf("delivery.result: message_id=%d to=%s status=provider_blocked provider=%s reason=%s smtp_code=%d error=%s",
			entry.ID, toRedacted, result.Provider, result.ProviderReason, result.SMTPCode, result.Error) // pii-ok: toRedacted was produced by loghash.Recipient above
	case DeliveryStatusProviderHeld:
		entry.HeldProvider = result.Provider
		if q.metrics != nil {
			q.metrics.ProviderHoldPreventionsTotal.WithLabelValues(result.Provider).Inc()
		}
		if entry.Attempts < q.maxRetries {
			backoff := q.retryBackoffs[0]
			if entry.Attempts-1 < len(q.retryBackoffs) {
				backoff = q.retryBackoffs[entry.Attempts-1]
			}
			entry.NextRetry = time.Now().Add(backoff)
			if err := q.requeueKnownFailure(entry); err != nil {
				log.Printf("spool.update: id=%d error=%v", entry.ID, err)
				return
			}
			log.Printf("delivery.result: message_id=%d to=%s status=provider_held provider=%s reason=%s attempt=%d next_retry=%s",
				entry.ID, toRedacted, result.Provider, result.ProviderReason, entry.Attempts, entry.NextRetry.Format(time.RFC3339)) // pii-ok: toRedacted was produced by loghash.Recipient above
			return
		}
		result.Status = DeliveryStatusProviderHoldExpired
		log.Printf("delivery.result: message_id=%d to=%s status=provider_hold_expired provider=%s attempts=%d",
			entry.ID, toRedacted, result.Provider, entry.Attempts) // pii-ok: toRedacted was produced by loghash.Recipient above
	case DeliveryStatusAuthorizationBlocked:
		log.Printf("delivery.result: message_id=%d to=%s status=authorization_blocked reason=%s",
			entry.ID, toRedacted, result.Error) // pii-ok: toRedacted was produced by loghash.Recipient above
	case DeliveryStatusAuthorizationDeferred:
		if entry.Attempts < q.maxRetries {
			backoff := q.retryBackoffs[0]
			if entry.Attempts-1 < len(q.retryBackoffs) {
				backoff = q.retryBackoffs[entry.Attempts-1]
			}
			entry.NextRetry = time.Now().Add(backoff)
			if err := q.requeueKnownFailure(entry); err != nil {
				log.Printf("spool.update: id=%d error=%v", entry.ID, err)
				return
			}
			log.Printf("delivery.result: message_id=%d to=%s status=authorization_deferred attempt=%d next_retry=%s reason=%s",
				entry.ID, toRedacted, entry.Attempts, entry.NextRetry.Format(time.RFC3339), result.Error) // pii-ok: toRedacted was produced by loghash.Recipient above
			return
		}
		result.Status = DeliveryStatusAuthorizationBlocked
		log.Printf("delivery.result: message_id=%d to=%s status=authorization_blocked attempts=%d reason=%s",
			entry.ID, toRedacted, entry.Attempts, result.Error) // pii-ok: toRedacted was produced by loghash.Recipient above
	case "deferred":
		entry.HeldProvider = ""
		if entry.Attempts < q.maxRetries {
			backoff := q.retryBackoffs[0]
			if entry.Attempts-1 < len(q.retryBackoffs) {
				backoff = q.retryBackoffs[entry.Attempts-1]
			}
			entry.NextRetry = time.Now().Add(backoff)
			// Update spool with new attempt count so it survives restart
			if err := q.requeueKnownFailure(entry); err != nil {
				log.Printf("spool.update: id=%d error=%v", entry.ID, err)
				return
			}
			log.Printf("delivery.result: message_id=%d to=%s status=deferred attempt=%d next_retry=%s error=%s",
				entry.ID, toRedacted, entry.Attempts, entry.NextRetry.Format(time.RFC3339), result.Error)
			return // don't call onDelivery yet — will retry
		}
		// Max retries exhausted — treat as bounce
		result.Status = "bounced"
		log.Printf("delivery.result: message_id=%d to=%s status=bounced (max retries) attempts=%d", entry.ID, toRedacted, entry.Attempts)
	}

	// Remove from spool — message reached terminal state
	if q.spool != nil {
		if err := q.spool.Remove(entry.ID); err != nil {
			log.Printf("spool.remove: id=%d error=%v", entry.ID, err)
		}
	}

	if q.onDelivery != nil {
		q.onDelivery(result)
	}
}

// deliverMessage uses the default MX lookup and guarded SMTP dialer without
// a provider hold gate. Production delivery paths supply the shared gate
// through deliverMessageWithProviderHolds.
func deliverMessage(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
	return deliverMessageWith(
		ctx, entry, relayDomain,
		lookupDeliveryMX,
		dialPublicMX,
	)
}

// dialPublicMX is the load-bearing production dialer for every direct-MX
// outbound path. The recipient controls DNS, so the SSRF guard must run after
// resolution to prevent MX/A records from targeting loopback, link-local, or
// private addresses.
func dialPublicMX(ctx context.Context, mxHost string) (net.Conn, error) {
	d := net.Dialer{Timeout: defaultMXDialTimeout, Control: ssrfguard.DialControl}
	return d.DialContext(ctx, "tcp", mxHost+":25")
}

// deliverMessageWith is the production deliver path, parameterized on
// the MX lookup and TCP dialer it uses. Production wires these to
// net.DefaultResolver.LookupMX and a tcp dialer to "<mxHost>:25"; tests
// can swap them to redirect the real deliver path at a fake MTA on a
// random local port. relayDomain is sent as the EHLO hostname
// per RFC 5321 §4.1.1.1.
func deliverMessageWith(
	ctx context.Context,
	entry *QueueEntry,
	relayDomain string,
	lookupMX func(ctx context.Context, domain string) ([]*net.MX, error),
	dialMX func(ctx context.Context, mxHost string) (net.Conn, error),
) DeliveryResult {
	return deliverMessageWithProviderHolds(ctx, entry, relayDomain, lookupMX, dialMX, nil)
}

func deliverMessageWithProviderHolds(
	ctx context.Context,
	entry *QueueEntry,
	relayDomain string,
	lookupMX func(ctx context.Context, domain string) ([]*net.MX, error),
	dialMX func(ctx context.Context, mxHost string) (net.Conn, error),
	holdGate ProviderHoldGate,
) (result DeliveryResult) {
	return deliverMessageWithPolicy(ctx, entry, lookupMX, holdGate, func(ctx context.Context, host string) (int, string, error) {
		return deliverToMX(ctx, host, entry.From, entry.To.Email, entry.Data, relayDomain, dialMX)
	})
}

func deliverPDSMessageWith(ctx context.Context, entry *QueueEntry, relayDomain string,
	lookupMX func(context.Context, string) ([]*net.MX, error),
	dialMX func(context.Context, string) (net.Conn, error), holdGate ProviderHoldGate) DeliveryResult {
	delivery := entry.PDSDomain
	if delivery == nil {
		delivery = &PDSDeliveryDomain{}
		defer delivery.Close()
	}
	return deliverMessageWithPolicy(ctx, entry, func(ctx context.Context, domain string) ([]*net.MX, error) {
		if !strings.EqualFold(delivery.domain, domain) || delivery.domain == "" {
			delivery.Close()
			delivery.records, delivery.lookupErr = lookupMX(ctx, domain)
			delivery.domain = domain
		}
		return delivery.records, delivery.lookupErr
	}, holdGate, func(ctx context.Context, host string) (int, string, error) {
		return delivery.session.deliver(ctx, host, entry.From, entry.To.Email, entry.Data, relayDomain, dialMX, entry.DSNNotify, true)
	})
}

func deliverMessageWithPolicy(ctx context.Context, entry *QueueEntry,
	lookupMX func(context.Context, string) ([]*net.MX, error), holdGate ProviderHoldGate,
	deliverMX func(context.Context, string) (int, string, error)) (result DeliveryResult) {
	result = DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email}

	// Extract recipient domain
	parts := strings.SplitN(entry.To.Email, "@", 2)
	if len(parts) != 2 {
		result.Status = "bounced"
		result.SMTPCode = 550
		result.Error = "invalid recipient address"
		return result
	}
	domain := parts[1]

	// Look up MX records
	mxRecords, err := lookupMX(ctx, domain)
	if err != nil {
		result.Status = "deferred"
		result.retryStage = "mx_lookup"
		result.Error = fmt.Sprintf("MX lookup failed: %v", err)
		return result
	}

	if len(mxRecords) == 0 {
		// Fall back to A record (RFC 5321 §5.1)
		mxRecords = []*net.MX{{Host: domain, Pref: 0}}
	}

	// RFC 7505 null MX: a sole MX 0 . explicitly declares that the domain
	// accepts no email. Do not pass the empty host to the dial/SSRF path and,
	// critically, do not classify this local policy fact as a recipient bounce.
	if len(mxRecords) == 1 && strings.TrimSpace(mxRecords[0].Host) == "." {
		result.Status = DeliveryStatusUndeliverable
		result.SMTPCode = 556
		result.Error = "recipient domain publishes a null MX"
		return result
	}

	// Resolve the provider from MX ownership and consult the durable hold before
	// ANY TCP connection. The lookup itself is safe/read-only; the policy's
	// load-bearing guarantee is zero outbound SMTP while held.
	var probeProvider string
	var skippedMX bool
	if holdGate != nil {
		seen := make(map[string]struct{})
		for _, mx := range mxRecords {
			provider := providerForMXHost(mx.Host)
			if provider == "" {
				continue
			}
			if _, ok := seen[provider]; ok {
				continue
			}
			seen[provider] = struct{}{}
			holdID, held, probe, reason, err := holdGate.CheckProviderDeliveryHold(ctx, provider)
			if err != nil {
				result.Status = DeliveryStatusProviderHeld
				result.Provider = provider
				result.ProviderReason = ProviderHoldReasonStoreUnavailable
				result.Error = "provider delivery hold state unavailable; delivery failed closed"
				return result
			}
			if held {
				result.Status = DeliveryStatusProviderHeld
				result.Provider = provider
				result.ProviderReason = reason
				result.ProviderHoldID = holdID
				result.Error = "provider delivery hold active"
				return result
			}
			if probe {
				probeProvider = provider
				result.Provider = provider
				result.ProviderReason = reason
				result.ProviderProbeHoldID = holdID
				defer func() {
					if err := holdGate.RecordProviderDeliveryProbeResult(context.Background(), holdID, result.Status, result.SMTPCode); err != nil {
						log.Printf("delivery.provider_probe_result_error: hold_id=%d provider=%s error=%v", holdID, provider, err)
					}
					// Keep the message queued if a probe gets a permanent rejection
					// after skipping an MX. Releasing the hold wakes the entry.
					if skippedMX && (result.Status == "bounced" || result.Status == DeliveryStatusProviderBlocked) {
						result.Status = DeliveryStatusProviderHeld
						result.ProviderHoldID = holdID
					}
				}()
				break
			}
		}
	}

	// Try MXs in preference order. A probe's result must come from its provider.
	var lastErr error
	var lastCode int
	for _, mx := range mxRecords {
		if probeProvider != "" && providerForMXHost(mx.Host) != probeProvider {
			skippedMX = true
			continue
		}
		host := strings.TrimSuffix(mx.Host, ".")
		code, tlsOutcome, err := deliverMX(ctx, host)
		// Record the most recent attempt's TLS outcome ("" when the
		// attempt died before the STARTTLS decision). On success this is
		// the winning MX's outcome; on total failure it's the last one
		// tried — either way it's what the metric + alerter care about.
		result.TLSOutcome = tlsOutcome
		if err == nil {
			result.Status = "sent"
			result.SMTPCode = code
			return result
		}
		lastErr = err
		lastCode = code
		if errors.Is(err, errDeliveryUncertain) {
			result.Status = DeliveryStatusUncertain
			result.Error = err.Error()
			return result
		}

		// SSRF guard rejection is a permanent, non-retryable failure.
		if errors.Is(err, ssrfguard.ErrUnsafeAddress) {
			result.Status = "bounced"
			result.SMTPCode = 550
			result.Error = err.Error()
			return result
		}

		// 5xx = permanent failure, don't try other MXes
		if code >= 500 && code < 600 {
			if provider, reason, blocked := classifyProviderPolicyBlock(host, err.Error()); blocked {
				result.Status = DeliveryStatusProviderBlocked
				result.SMTPCode = code
				result.Error = err.Error()
				result.Provider = provider
				result.ProviderReason = reason
				return result
			}
			result.Status = "bounced"
			result.SMTPCode = code
			result.Error = err.Error()
			return result
		}
	}

	// All MXes failed with temporary errors
	result.Status = "deferred"
	result.SMTPCode = lastCode
	if lastErr != nil {
		result.Error = lastErr.Error()
		var op *net.OpError
		switch {
		case errors.As(lastErr, &op) && op.Op == "dial":
			result.retryStage = "connect"
		case result.TLSOutcome == tlsOutcomeHandshakeFailed:
			result.retryStage = "starttls"
		case result.TLSOutcome == "":
			result.retryStage = "smtp_setup"
		default:
			result.retryStage = "smtp"
		}
	}
	return result
}

// TLS outcome labels for a single MX delivery attempt. Recorded on
// DeliveryResult.TLSOutcome and, from the queue worker, into the
// atmosphere_relay_delivery_tls_total{outcome} counter the metrics
// alerter watches. String values are the metric label values — don't
// rename without updating infra/nixos/scripts/comail-metrics-alerter.sh.
const (
	// tlsOutcomeVerified: STARTTLS completed and the MX cert chain
	// verified against our roots. The common case for big providers.
	tlsOutcomeVerified = "verified"
	// tlsOutcomeUnverified: STARTTLS completed — the channel IS
	// encrypted — but the cert chain did not verify (self-signed,
	// expired, or a distrusted root like the 2026-04-15 DigiCert G1
	// distrust that broke *.protection.outlook.com).
	// Delivery proceeds: opportunistic TLS per RFC 7435 authenticates
	// nothing, matching every production MTA's default posture.
	tlsOutcomeUnverified = "unverified"
	// tlsOutcomeHandshakeFailed: the TLS handshake itself failed after
	// STARTTLS was offered. The SMTP session is unusable (net/smtp has
	// already swapped in the TLS wrapper), so the attempt returns an
	// explicit error and the queue defers/retries. Never downgraded to
	// plaintext: an MX that offers STARTTLS but can't complete a
	// TLS 1.2+ handshake is either broken or being MITM-stripped, and
	// both deserve a deferral, not our message in the clear.
	tlsOutcomeHandshakeFailed = "handshake_failed"
	// tlsOutcomeNotOffered: the MX did not advertise STARTTLS;
	// delivered in the clear (legacy SMTP posture, unchanged).
	tlsOutcomeNotOffered = "not_offered"
)

// mxTLSVerifyRoots overrides the root pool used by the observability-
// only cert verification in deliverToMX. nil (production) means the
// system pool. Test seam: lets tests assert the "verified" outcome
// without minting a system-trusted cert.
var mxTLSVerifyRoots *x509.CertPool

// verifyMXCert checks the MX's presented chain against our roots for
// OBSERVABILITY ONLY — the result is logged and counted, never used to
// abort the delivery. Mirrors what crypto/tls would have done natively
// had we not set InsecureSkipVerify (leaf against roots+intermediates,
// hostname match on mxHost).
func verifyMXCert(cs tls.ConnectionState, mxHost string) error {
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("no peer certificates presented")
	}
	opts := x509.VerifyOptions{
		DNSName:       mxHost,
		Roots:         mxTLSVerifyRoots, // nil = system pool
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := cs.PeerCertificates[0].Verify(opts)
	return err
}

// deliverToMX connects to a single MX host and delivers the message.
// relayDomain is sent as the EHLO hostname per RFC 5321 §4.1.1.1.
// Returns the SMTP response code, the TLS outcome of the attempt (one
// of the tlsOutcome* constants, "" when the attempt failed before the
// STARTTLS decision), and any error. dialMX must produce a connection
// already pointed at the destination MX (production wires this to a
// tcp dialer to "<mxHost>:25").
//
// TLS posture is opportunistic per RFC 7435:
// encryption always when offered, authentication never required.
// Certificate verification runs for observability (log + metric) but
// cannot fail the handshake — MX-to-MX SMTP has no meaningful cert
// authentication story absent DANE/MTA-STS, and fail-closed
// verification silently blackholed every Microsoft-hosted recipient
// when DigiCert G1 was distrusted. A future MTA-STS/DANE layer can
// selectively enforce verification per policy on top of this.
func deliverToMX(
	ctx context.Context,
	mxHost, from, to string,
	data []byte,
	relayDomain string,
	dialMX func(ctx context.Context, mxHost string) (net.Conn, error),
) (int, string, error) {
	var session mxSession
	defer session.close()
	return session.deliver(ctx, mxHost, from, to, data, relayDomain, dialMX, nil, false)
}

// PDSDeliveryDomain belongs to one sequential domain worker for a single send.
type PDSDeliveryDomain struct {
	domain    string
	records   []*net.MX
	lookupErr error
	session   mxSession
}

func (d *PDSDeliveryDomain) Close() { d.session.close() }

type mxSession struct {
	host       string
	conn       net.Conn
	client     *smtp.Client
	tlsOutcome string
}

func (s *mxSession) close() {
	if s.conn != nil {
		_ = s.conn.Close()
	}
	*s = mxSession{}
}

func (s *mxSession) deliver(ctx context.Context, mxHost, from, to string, data []byte, relayDomain string, dialMX func(context.Context, string) (net.Conn, error), notify []string, pds bool) (code int, outcome string, err error) {
	if len(notify) != 0 {
		seen := map[string]bool{}
		for _, value := range notify {
			if (value != "SUCCESS" && value != "FAILURE" && value != "DELAY" && value != "NEVER") || seen[value] || (value == "NEVER" && len(notify) != 1) {
				return 0, "", errors.New("invalid DSN notification options")
			}
			seen[value] = true
		}
		address, err := mail.ParseAddress(to)
		if err != nil || address.Address != to || address.Name != "" || strings.ContainsAny(to, "<>\r\n") {
			return 0, "", errors.New("invalid recipient address")
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if s.host != mxHost {
		s.close()
	}
	if s.conn == nil {
		s.conn, err = dialMX(ctx, mxHost)
		if err != nil {
			return 0, "", fmt.Errorf("connect to %s: %w", mxHost, err)
		}
		s.host = mxHost
	}
	conn := s.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		if !stop() || err != nil {
			s.close()
		}
	}()
	deadline := time.Now().Add(defaultDeliveryTimeout)
	if requestDeadline, ok := ctx.Deadline(); ok && requestDeadline.Before(deadline) {
		deadline = requestDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, "", fmt.Errorf("SMTP deadline: %w", err)
	}
	reused := s.client != nil
	if !reused {
		s.client, s.tlsOutcome, err = openSMTPClient(conn, mxHost, relayDomain)
		if err != nil {
			return 0, s.tlsOutcome, err
		}
	}
	client, tlsOutcome := s.client, s.tlsOutcome

	if pds {
		headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
		if headerEnd < 0 {
			return 0, tlsOutcome, errors.New("invalid message headers")
		}
		if hasNonASCII([]byte(from)) || hasNonASCII([]byte(to)) || hasNonASCII(data[:headerEnd]) {
			if supported, _ := client.Extension("SMTPUTF8"); !supported {
				return 0, tlsOutcome, errors.New("recipient server does not support SMTPUTF8")
			}
		}
		if hasNonASCII(data[headerEnd+4:]) {
			if supported, _ := client.Extension("8BITMIME"); !supported {
				return 0, tlsOutcome, errors.New("recipient server does not support 8BITMIME")
			}
		}
	}
	if len(notify) != 0 {
		if supported, _ := client.Extension("DSN"); !supported {
			return 0, tlsOutcome, errors.New("recipient server does not support DSN")
		}
	}

	// MAIL FROM
	if err := client.Mail(from); err != nil {
		// An idle peer can close between transactions. No DATA has been sent.
		if reused && smtpCode(err) == 0 && ctx.Err() == nil {
			s.close()
			return s.deliver(ctx, mxHost, from, to, data, relayDomain, dialMX, notify, pds)
		}
		return smtpCode(err), tlsOutcome, fmt.Errorf("MAIL FROM: %w", err)
	}

	// RCPT TO
	var rcptErr error
	if len(notify) == 0 {
		rcptErr = client.Rcpt(to)
	} else {
		var id uint
		id, rcptErr = client.Text.Cmd("RCPT TO:<%s> NOTIFY=%s", to, strings.Join(notify, ","))
		if rcptErr == nil {
			client.Text.StartResponse(id)
			_, _, rcptErr = client.Text.ReadResponse(25)
			client.Text.EndResponse(id)
		}
	}
	if err := rcptErr; err != nil {
		return smtpCode(err), tlsOutcome, fmt.Errorf("RCPT TO: %w", err)
	}

	// DATA
	w, err := client.Data()
	if err != nil {
		return smtpCode(err), tlsOutcome, fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return 0, tlsOutcome, fmt.Errorf("write data: %w", err)
	}
	if err := w.Close(); err != nil {
		if code := smtpCode(err); code < 400 || code >= 600 {
			return 0, tlsOutcome, fmt.Errorf("%w: close data: %v", errDeliveryUncertain, err)
		}
		return smtpCode(err), tlsOutcome, fmt.Errorf("close data: %w", err)
	}

	// DATA 250 completes this transaction. The next recipient starts with MAIL.
	return 250, tlsOutcome, nil
}

func openSMTPClient(conn net.Conn, mxHost, relayDomain string) (*smtp.Client, string, error) {
	client, err := smtp.NewClient(conn, mxHost)
	if err != nil {
		return nil, "", fmt.Errorf("smtp client %s: %w", mxHost, err)
	}

	// Send EHLO with our own domain, not the destination MX hostname.
	// RFC 5321 §4.1.1.1 requires the EHLO argument to be the FQDN of the sender.
	ehlo := relayDomain
	if ehlo == "" {
		ehlo = "localhost" // fallback for tests
	}
	if err := client.Hello(ehlo); err != nil {
		return nil, "", fmt.Errorf("EHLO %s to %s: %w", ehlo, mxHost, err)
	}

	// Opportunistic STARTTLS (RFC 7435). InsecureSkipVerify is
	// deliberate and load-bearing — see the function comment. The
	// VerifyConnection callback re-runs the verification crypto/tls
	// would have done and records the result, but always returns nil so
	// an unverifiable cert (e.g. the 2026 DigiCert-G1-distrusted
	// Microsoft MX chains) cannot poison the session.
	tlsOutcome := tlsOutcomeNotOffered
	if ok, _ := client.Extension("STARTTLS"); ok {
		var verifyErr error
		tlsConfig := &tls.Config{
			ServerName:         mxHost,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				verifyErr = verifyMXCert(cs, mxHost)
				return nil // observability only — never fail the handshake
			},
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			// The net/smtp client has already swapped the connection to
			// the TLS wrapper: after a failed handshake the session is
			// poisoned and any further command would just re-surface
			// this error (the pre-#1659 "continue without TLS" branch
			// was dead on arrival for exactly that reason). Return
			// explicitly so the queue defers and retries.
			log.Printf("delivery.attempt: mx=%s tls_used=false tls_error=%v", mxHost, err)
			return nil, tlsOutcomeHandshakeFailed, fmt.Errorf("STARTTLS handshake with %s: %w", mxHost, err)
		}
		if verifyErr != nil {
			tlsOutcome = tlsOutcomeUnverified
			log.Printf("delivery.attempt: mx=%s tls_used=true tls_verified=false verify_error=%v", mxHost, verifyErr)
		} else {
			tlsOutcome = tlsOutcomeVerified
			log.Printf("delivery.attempt: mx=%s tls_used=true tls_verified=true", mxHost)
		}
	} else {
		log.Printf("delivery.attempt: mx=%s tls_used=false (not offered)", mxHost)
	}

	return client, tlsOutcome, nil
}

func hasNonASCII(data []byte) bool {
	for _, b := range data {
		if b >= 0x80 {
			return true
		}
	}
	return false
}

// smtpCode extracts the SMTP status code from an error, or returns 0.
func smtpCode(err error) int {
	if err == nil {
		return 0
	}
	s := err.Error()
	if len(s) >= 3 && s[0] >= '1' && s[0] <= '5' {
		code := 0
		for i := 0; i < 3; i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0
			}
			code = code*10 + int(s[i]-'0')
		}
		return code
	}
	return 0
}

// VERPReturnPath generates a VERP Return-Path for bounce identification.
// Format: bounces+<member_hash>+<recipient_hash>@atmos.email
func VERPReturnPath(memberDID, recipient, relayDomain string) string {
	memberHash := shortHash(memberDID)
	recipientHash := shortHash(recipient)
	return fmt.Sprintf("bounces+%s+%s@%s", memberHash, recipientHash, relayDomain)
}

func shortHash(input string) string {
	h := sha256.Sum256([]byte(input))
	return hex.EncodeToString(h[:8]) // 16 hex chars — 64 bits avoids birthday collisions up to ~4B entries
}
