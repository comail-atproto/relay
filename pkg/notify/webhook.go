// SPDX-License-Identifier: AGPL-3.0-or-later

// Package notify sends operator webhook events and drains durable notification
// queues. Sender.Fire makes one asynchronous attempt, logs failures and drops
// events above its concurrency cap. QueueWorker retries persisted notifications
// and dead-letters exhausted rows.
//
// Webhook signatures use HMAC-SHA256 over "<timestamp>.<body>" in the
// X-Atmos-Signature header. Receivers must verify the signature and enforce a
// freshness window; see VerifySignature.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// WebhookSemaphoreCap bounds concurrent Fire requests. Saturated calls are
// logged and dropped rather than queued, keeping caller latency independent
// of the webhook receiver.
const WebhookSemaphoreCap = 10

// EventKind enumerates the events the webhook currently carries.
// Adding a new kind means authoring the call site too — there is no
// runtime-configurable event matrix.
type EventKind string

const (
	// KindMemberPending fires when a new enrollment lands in pending
	// status and is waiting for operator approval.
	KindMemberPending EventKind = "member_pending"

	// KindMemberApproved fires when an operator approves a pending
	// member, transitioning them to active.
	KindMemberApproved EventKind = "member_approved"

	// KindMemberSuspended fires when a member is suspended — whether by
	// the admin-force suspend action or by an Osprey auto-suspension.
	KindMemberSuspended EventKind = "member_suspended"

	// KindMemberReactivated fires when a suspended member is returned
	// to active status by operator action.
	KindMemberReactivated EventKind = "member_reactivated"

	// KindMemberDomainAdded fires when an existing member enrolls an
	// additional sending domain. Informational — the operator may want
	// visibility but no action is required when the member is already
	// approved.
	KindMemberDomainAdded EventKind = "member_domain_added"

	// KindDMARCWarning fires when a sending domain's DMARC fail rate
	// crosses the warning threshold (default 10%). Informational —
	// operator should review the affected domain's alignment setup.
	// MemberDomain carries the sender domain (policy_published/domain
	// from the report); Reason carries the human-readable rate summary.
	KindDMARCWarning EventKind = "dmarc_warning"

	// KindDMARCFailure fires when a sending domain's DMARC fail rate
	// crosses the critical threshold (default 25%). High signal — an
	// upstream provider is rejecting a meaningful fraction of the
	// member's traffic, which puts the relay's IP reputation at risk.
	KindDMARCFailure EventKind = "dmarc_failure"
)

// Event is the payload shape every webhook call carries. Fields are
// deliberately flat (no nested objects) so receivers can extract what
// they need without a schema library.
type Event struct {
	// Kind names the event; receivers can filter on this before
	// unmarshaling the rest of the payload.
	Kind EventKind `json:"kind"`
	// Timestamp is the wall-clock at which the event fired, RFC3339 UTC.
	Timestamp string `json:"timestamp"`
	// MemberDID is the atproto DID of the affected member.
	MemberDID string `json:"memberDid,omitempty"`
	// MemberDomain is the sending domain. Some events are DID-level
	// (member_approved), others are domain-level (new enrollment for a
	// second domain under an existing DID) — both populate this field.
	MemberDomain string `json:"memberDomain,omitempty"`
	// AdminURL is a deep link to the /admin/members/<did> page so the
	// operator can click through from the notification to review or
	// act. Empty when the event doesn't correspond to a specific
	// member (e.g. future relay-wide alerts).
	AdminURL string `json:"adminUrl,omitempty"`
	// Reason carries a short machine-oriented string for suspensions
	// (e.g. "bounce_rate_high", "manual_suspension", "osprey_rule").
	// Empty for events that don't need a reason.
	Reason string `json:"reason,omitempty"`
	// ContactEmail is the member's configured contact, when available.
	// Included so operator workflows can reach out via a second channel.
	ContactEmail string `json:"contactEmail,omitempty"`
}

// Sender dispatches events to a configured webhook URL. Constructed
// once at startup and shared across call sites. Safe for concurrent use.
type Sender struct {
	url    string
	secret []byte
	client *http.Client

	// sem caps concurrent Fire goroutines. A non-blocking send into
	// sem reserves a slot; a receive on completion releases it. When
	// sem is full, Fire drops the event and increments dropCount.
	sem chan struct{}

	// inFlightCount tracks the current number of running Fire
	// goroutines. Exposed via inFlight() for tests only.
	inFlightCount atomic.Int64

	// dropCount counts events dropped due to a saturated semaphore.
	// Exposed via dropped() for tests; also surfaced in the log line
	// at the drop site so operators can see saturation in real time.
	dropCount atomic.Int64
}

// NewSender returns nil for an empty URL. A configured secret signs requests;
// receivers must validate X-Atmos-Signature before acting on them.
//
// The URL must be operator-configured and validated by startup wiring. A plain
// HTTP client intentionally permits supported loopback sidecars and internal
// receivers. Do not pass member-controlled destinations to this sender.
func NewSender(url, secret string) *Sender {
	if url == "" {
		return nil
	}
	return &Sender{
		url:    url,
		secret: []byte(secret),
		client: &http.Client{Timeout: 10 * time.Second},
		sem:    make(chan struct{}, WebhookSemaphoreCap),
	}
}

// inFlight samples the atomic count of Fire goroutines for tests.
func (s *Sender) inFlight() int64 {
	if s == nil {
		return 0
	}
	return s.inFlightCount.Load()
}

// dropped returns the number of events Fire has dropped due to a
// saturated semaphore since this Sender was constructed. Test-only.
func (s *Sender) dropped() int64 {
	if s == nil {
		return 0
	}
	return s.dropCount.Load()
}

// Send dispatches an event. Blocks until the HTTP call completes or
// the per-call timeout fires — callers who want fire-and-forget should
// wrap in a goroutine. We keep Send synchronous so tests and retrying
// wrappers can observe outcomes.
func (s *Sender) Send(ctx context.Context, ev Event) error {
	if s == nil {
		return nil
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "comail-notify/1")
	if len(s.secret) > 0 {
		ts := time.Now().Unix()
		mac := hmac.New(sha256.New, s.secret)
		// Sign timestamp.body so replay attempts fail past the receiver's
		// freshness window. See notify.VerifySignature for the match.
		fmt.Fprintf(mac, "%d.", ts)
		mac.Write(body)
		req.Header.Set("X-Atmos-Signature",
			fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil))))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

// Fire attempts asynchronous delivery without waiting for webhook success.
// It logs and drops events when WebhookSemaphoreCap requests are in flight.
// Use the durable queue when delivery needs retries.
func (s *Sender) Fire(ev Event) {
	if s == nil {
		return
	}
	select {
	case s.sem <- struct{}{}:
	default:
		drops := s.dropCount.Add(1)
		log.Printf("notify.fire.dropped: kind=%s did=%s reason=semaphore_full cap=%d total_drops=%d",
			ev.Kind, ev.MemberDID, WebhookSemaphoreCap, drops)
		return
	}

	s.inFlightCount.Add(1)
	// Recover transport panics without crashing the process. Deferred cleanup
	// releases the semaphore and in-flight count even if Send panics.
	relay.GoSafe("notify.fire", func() {
		defer func() {
			s.inFlightCount.Add(-1)
			<-s.sem
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Send(ctx, ev); err != nil {
			log.Printf("notify.fire: kind=%s did=%s error=%v", ev.Kind, ev.MemberDID, err)
		} else {
			log.Printf("notify.fire: kind=%s did=%s success=true", ev.Kind, ev.MemberDID)
		}
	})
}
