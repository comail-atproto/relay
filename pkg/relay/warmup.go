// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// WarmupSender builds and queues warmup emails on behalf of an owned sending
// identity (the operator relay domain or an operator/cooperative-owned DID
// domain). Bypasses rate limiting and suppression since these are
// operator-initiated sends to known seed addresses. The two send shapes —
// SendOperatorBatch (shared-platform batch, single-domain DKIM) and
// SendOne/SendBatch (our-domain drip, dual-domain DKIM) — are the two facets
// of the owned-domains warming model driven by OwnedDomainsWarmer.
type WarmupSender struct {
	seedAddresses      []string
	fromLocalParts     []string
	memberLookup       func(ctx context.Context, did string) (*MemberWithDomains, error)
	queue              *Queue
	operatorKeys       *DKIMKeys
	operatorDKIMDomain string
	relayDomain        string
	// ownedSenderDomains is the exact operator-controlled domain allowlist
	// for scheduled and manually-triggered warmup. It is deliberately
	// independent of member enrollment and DID ownership: neither condition
	// proves that Comail itself owns a domain. An empty map fails closed.
	ownedSenderDomains map[string]struct{}
	// verpSigner produces the HMAC-authenticated VERP Return-Path for
	// warmup sends. It MUST be the same signer the inbound port-25 server
	// verifies with, otherwise warmup bounces fail ParseAndVerify. Nil
	// falls back to the legacy unsigned format (tests and legacy wiring).
	verpSigner *VERPSigner

	// store is optional. When set, every warming lane loads
	// active seed addresses from warmup_seed_addresses and operator warmup
	// sends are persisted for dashboard observability. Customer domain-
	// authentication tests deliberately do not enter the warmup ledger.
	store *relaystore.Store

	insertMessage func(ctx context.Context, did, from, to, msgID string) (int64, error)
	incrSendCount func(ctx context.Context, did string)

	// domainPauseCheck reports whether a given sending domain is paused.
	// When non-nil and returns paused=true, SendOne and
	// SendBatch skip the send and return an empty WarmupResult with no
	// error. nil disables the gate (legacy callers continue to send).
	domainPauseCheck func(ctx context.Context, domain string) (paused bool, reason string, err error)

	// warmupEligibilityCheck reports whether a given sending domain is
	// cleared for warmup sends. False means the
	// send-test gate hasn't passed yet (new enrollment that hasn't been
	// flipped by ops, or receiver evidence has not auto-flipped it). SendOne / SendBatch skip the send in that case
	// — empty WarmupResult, no error. nil callback disables the gate
	// for back-compat with tests and legacy wiring.
	warmupEligibilityCheck func(ctx context.Context, domain string) (eligible bool, err error)

	// safetyPolicyCheck reloads relay-owned authorization and, when configured,
	// live Osprey policy at the final pre-queue boundary. It is intentionally
	// absent from the shared operator-domain lane.
	safetyPolicyCheck func(ctx context.Context, did, domain string) error

	// destinationBreaker blocks warmup sends to recipient domains that
	// are repeatedly bouncing. Fed by the delivery
	// handler; nil disables the gate.
	destinationBreaker *DestinationCircuitBreaker
}

// WarmupConfig configures the warmup sender.
type WarmupConfig struct {
	SeedAddresses      []string
	FromLocalParts     []string // local parts to rotate (default ["scott"])
	MemberLookup       func(ctx context.Context, did string) (*MemberWithDomains, error)
	Queue              *Queue
	OperatorKeys       *DKIMKeys
	OperatorDKIMDomain string
	RelayDomain        string
	// OwnedSenderDomains is the exact, case-insensitive allowlist for every
	// operator warmup send. Customer domain-authentication tests do not use
	// this path and remain available to the customer who owns the domain.
	OwnedSenderDomains []string
	// VERPSigner signs warmup bounce Return-Paths with the same key the
	// inbound server verifies against. Nil
	// falls back to the legacy unsigned VERP format.
	VERPSigner    *VERPSigner
	InsertMessage func(ctx context.Context, did, from, to, msgID string) (int64, error)
	IncrSendCount func(ctx context.Context, did string)

	// DomainPauseCheck is optional. When supplied, warmup sends consult
	// it before dispatching to skip domains that have been paused for
	// reputation reasons. Wire to
	// `(*relaystore.Store).GetDomainPauseInfo`.
	DomainPauseCheck func(ctx context.Context, domain string) (paused bool, reason string, err error)

	// WarmupEligibilityCheck is optional. When supplied, warmup sends
	// consult it before dispatching to skip domains that haven't
	// cleared the send-test gate. Wire to
	// `(*relaystore.Store).IsWarmupEligible`.
	WarmupEligibilityCheck func(ctx context.Context, domain string) (eligible bool, err error)

	// SafetyPolicyCheck is optional for legacy/test callers. Production wires
	// a live relay-store and Osprey check so every member-originated lane honors
	// the same final authorization policy as SMTP and HTTP submissions.
	SafetyPolicyCheck func(ctx context.Context, did, domain string) error

	// DestinationBreaker is optional. When supplied, warmup sends skip
	// recipient domains whose circuit breaker is open.
	DestinationBreaker *DestinationCircuitBreaker
}

func NewWarmupSender(cfg WarmupConfig) *WarmupSender {
	fromParts := cfg.FromLocalParts
	if len(fromParts) == 0 {
		fromParts = []string{"scott"}
	}
	ownedSenderDomains := make(map[string]struct{}, len(cfg.OwnedSenderDomains))
	for _, domain := range relaystore.NormalizeWarmupSenderDomains(cfg.OwnedSenderDomains) {
		ownedSenderDomains[domain] = struct{}{}
	}
	return &WarmupSender{
		seedAddresses:          cfg.SeedAddresses,
		fromLocalParts:         fromParts,
		memberLookup:           cfg.MemberLookup,
		queue:                  cfg.Queue,
		operatorKeys:           cfg.OperatorKeys,
		operatorDKIMDomain:     cfg.OperatorDKIMDomain,
		relayDomain:            cfg.RelayDomain,
		ownedSenderDomains:     ownedSenderDomains,
		verpSigner:             cfg.VERPSigner,
		insertMessage:          cfg.InsertMessage,
		incrSendCount:          cfg.IncrSendCount,
		domainPauseCheck:       cfg.DomainPauseCheck,
		warmupEligibilityCheck: cfg.WarmupEligibilityCheck,
		safetyPolicyCheck:      cfg.SafetyPolicyCheck,
		destinationBreaker:     cfg.DestinationBreaker,
	}
}

func (w *WarmupSender) requireSafetyPolicy(ctx context.Context, member *MemberWithDomains, domain string) error {
	if w.safetyPolicyCheck == nil {
		return nil
	}
	if member == nil {
		return fmt.Errorf("member safety policy: account is unavailable")
	}
	if err := w.safetyPolicyCheck(ctx, member.DID, domain); err != nil {
		return fmt.Errorf("member safety policy: %w", err)
	}
	return nil
}

var (
	ErrWarmupDomainNotOwned   = errors.New("warmup sender domain is not operator-owned")
	ErrWarmupDomainIneligible = errors.New("warmup sender domain is paused or has not passed the send-test gate")
)

func (w *WarmupSender) requireOwnedSenderDomain(domain string) error {
	normalized := strings.ToLower(strings.TrimSpace(domain))
	if _, ok := w.ownedSenderDomains[normalized]; !ok {
		return fmt.Errorf("%w: %s", ErrWarmupDomainNotOwned, normalized)
	}
	return nil
}

// SetStore wires the optional relaystore. Used by both warming lanes to read
// seed addresses from the DB and persist per-send records.
func (w *WarmupSender) SetStore(store *relaystore.Store) {
	w.store = store
}

// SeedCount returns the number of seed addresses available for sends.
// When a store is wired, it counts active seeds from the database; this
// keeps the admin UI count accurate even when the env var is no longer used.
func (w *WarmupSender) SeedCount() int {
	seeds, err := w.activeSeedAddresses(context.Background())
	if err != nil {
		log.Printf("warmup.seed_count_error: %v", err)
		return 0
	}
	return len(seeds)
}

// activeSeedAddresses uses stored recipient controls whenever a store is wired.
func (w *WarmupSender) activeSeedAddresses(ctx context.Context) ([]string, error) {
	if w.store != nil {
		seeds, err := w.store.ListActiveWarmupSeeds(ctx)
		if err != nil {
			return nil, fmt.Errorf("load warmup seeds: %w", err)
		}
		return seeds, nil
	}
	return w.seedAddresses, nil
}

// WarmupResult reports what happened for each seed address.
type WarmupResult struct {
	Sent   int      `json:"sent"`
	Failed int      `json:"failed"`
	Errors []string `json:"errors,omitempty"`
}

// SendOne sends a single warmup email to the given seed address on behalf of
// an owned-domain DID (the our-domain drip lane). Template and From address
// are selected by recipientIdx to ensure variety across recipients within a
// batch.
func (w *WarmupSender) SendOne(ctx context.Context, did string, recipientIdx int) (*WarmupResult, error) {
	seeds, err := w.activeSeedAddresses(ctx)
	if err != nil {
		return nil, err
	}
	if recipientIdx < 0 || recipientIdx >= len(seeds) {
		return nil, fmt.Errorf("recipient index %d out of range [0, %d)", recipientIdx, len(seeds))
	}

	member, err := w.memberLookup(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("member lookup: %w", err)
	}
	if member == nil || len(member.Domains) == 0 {
		return nil, fmt.Errorf("member %s not found or has no domains", did)
	}
	domain := member.Domains[0]
	if err := w.requireOwnedSenderDomain(domain.Domain); err != nil {
		log.Printf("warmup.blocked_unowned_domain: did=%s domain=%s", loghash.ForLog(did), domain.Domain)
		return nil, err
	}

	// Pause gate. Skip silently — the scheduler will
	// pick a different member next tick, and we don't want to surface a
	// hard error on a deliberate operator/automatic pause.
	if w.domainPauseCheck != nil {
		paused, reason, err := w.domainPauseCheck(ctx, domain.Domain)
		if err != nil {
			// Transient pause-lookup failure: log but continue. Failing
			// closed (skipping the send) would silently halt warmup on a
			// store hiccup; failing open keeps the dripper running and the
			// active auto-pause evaluator still catches real reputation problems.
			log.Printf("warmup.pause_check_error: did=%s domain=%s err=%v",
				did, domain.Domain, err)
		} else if paused {
			log.Printf("warmup.skipped_paused: did=%s domain=%s reason=%q",
				did, domain.Domain, reason)
			return &WarmupResult{}, nil
		}
	}

	// Send-test gate. New enrollments default to
	// warmup_eligible=0 until ops flips it or distinct receiver evidence
	// with dkim=pass reaches the auto-flip threshold. Skip-and-log when
	// ineligible. Same fail-open-on-error semantics as the pause gate:
	// a store hiccup shouldn't silently halt warmup; auto-pause
	// catches real reputation problems.
	if w.warmupEligibilityCheck != nil {
		eligible, err := w.warmupEligibilityCheck(ctx, domain.Domain)
		if err != nil {
			log.Printf("warmup.eligibility_check_error: did=%s domain=%s err=%v",
				did, domain.Domain, err)
		} else if !eligible {
			log.Printf("warmup.skipped_ineligible: did=%s domain=%s reason=send_test_gate_not_passed",
				did, domain.Domain)
			return &WarmupResult{}, nil
		}
	}

	to := seeds[recipientIdx]

	if w.destinationBreaker != nil && w.destinationBreaker.IsOpen(to) {
		log.Printf("warmup.skipped_breaker: did=%s to=%s reason=destination_circuit_open", did, to)
		return &WarmupResult{}, nil
	}

	fromLocal := w.fromLocalParts[recipientIdx%len(w.fromLocalParts)]
	from := fromLocal + "@" + domain.Domain

	templates := warmupTemplates()
	tmpl := templates[recipientIdx%len(templates)]

	msgID := fmt.Sprintf("<%d.warmup@%s>", time.Now().UnixNano(), w.relayDomain)
	msg := buildWarmupMessage(from, to, msgID, tmpl)

	result := &WarmupResult{}
	if err := w.requireSafetyPolicy(ctx, member, domain.Domain); err != nil {
		return nil, err
	}
	if err := w.sendMessage(ctx, did, from, to, msgID, msg, tmpl.subject, relaystore.OpWarmupOurDomain, domain); err != nil {
		result.Failed = 1
		result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", to, err))
	} else {
		result.Sent = 1
	}
	return result, nil
}

// SendBatch sends one warmup email to each seed address on behalf of the
// given owned-domain DID (the manual per-DID "Send warmup batch" trigger on
// the member detail page). Template and From address vary per recipient.
// Returns the number sent and any per-recipient errors.
func (w *WarmupSender) SendBatch(ctx context.Context, did string) (*WarmupResult, error) {
	return w.SendBatchForDomain(ctx, did, "")
}

// ListMemberWarmupDomains returns enrolled domains cleared for operator warmup.
func (w *WarmupSender) ListMemberWarmupDomains(ctx context.Context, did string) ([]string, error) {
	member, err := w.memberLookup(ctx, did)
	if err != nil {
		return nil, err
	}
	if member == nil || member.DID != did || member.Status != relaystore.StatusActive {
		return nil, nil
	}
	var domains []string
	for _, domain := range member.Domains {
		err := w.checkSelectedWarmupDomain(ctx, domain.Domain)
		switch {
		case err == nil:
			domains = append(domains, domain.Domain)
		case errors.Is(err, ErrWarmupDomainNotOwned), errors.Is(err, ErrWarmupDomainIneligible):
			continue
		default:
			return nil, err
		}
	}
	return domains, nil
}

func (w *WarmupSender) checkSelectedWarmupDomain(ctx context.Context, domain string) error {
	if err := w.requireOwnedSenderDomain(domain); err != nil {
		return err
	}
	if w.warmupEligibilityCheck == nil {
		return fmt.Errorf("warmup eligibility check unavailable")
	}
	eligible, err := w.warmupEligibilityCheck(ctx, domain)
	if err != nil {
		return fmt.Errorf("check warmup eligibility: %w", err)
	}
	if !eligible {
		return ErrWarmupDomainIneligible
	}
	if w.domainPauseCheck != nil {
		paused, _, err := w.domainPauseCheck(ctx, domain)
		if err != nil {
			return fmt.Errorf("check warmup pause: %w", err)
		}
		if paused {
			return ErrWarmupDomainIneligible
		}
	}
	return nil
}

// SendBatchForDomain accepts an enrolled domain or defaults to the primary domain.
func (w *WarmupSender) SendBatchForDomain(ctx context.Context, did, selected string) (*WarmupResult, error) {
	seeds, err := w.activeSeedAddresses(ctx)
	if err != nil {
		return nil, err
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("no warmup seed addresses configured")
	}

	member, err := w.memberLookup(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("member lookup: %w", err)
	}
	if member == nil || len(member.Domains) == 0 {
		return nil, fmt.Errorf("member %s not found or has no domains", did)
	}
	domain := member.Domains[0]
	if selected != "" {
		if member.DID != did || member.Status != relaystore.StatusActive {
			return nil, ErrWarmupDomainNotOwned
		}
		matched := false
		for _, candidate := range member.Domains {
			if strings.EqualFold(candidate.Domain, selected) {
				domain, matched = candidate, true
				break
			}
		}
		if !matched {
			return nil, ErrWarmupDomainNotOwned
		}
		if err := w.checkSelectedWarmupDomain(ctx, domain.Domain); err != nil {
			return nil, err
		}
	} else if err := w.requireOwnedSenderDomain(domain.Domain); err != nil {
		log.Printf("warmup.blocked_unowned_domain: did=%s domain=%s", loghash.ForLog(did), domain.Domain)
		return nil, err
	}

	// Pause gate. Same semantics as SendOne: skip
	// silently on pause, log on transient lookup failure and continue.
	if selected == "" && w.domainPauseCheck != nil {
		paused, reason, err := w.domainPauseCheck(ctx, domain.Domain)
		if err != nil {
			log.Printf("warmup.pause_check_error: did=%s domain=%s err=%v",
				did, domain.Domain, err)
		} else if paused {
			log.Printf("warmup.skipped_paused: did=%s domain=%s reason=%q",
				did, domain.Domain, reason)
			return &WarmupResult{}, nil
		}
	}

	// Send-test gate. Same semantics as SendOne.
	if selected == "" && w.warmupEligibilityCheck != nil {
		eligible, err := w.warmupEligibilityCheck(ctx, domain.Domain)
		if err != nil {
			log.Printf("warmup.eligibility_check_error: did=%s domain=%s err=%v",
				did, domain.Domain, err)
		} else if !eligible {
			log.Printf("warmup.skipped_ineligible: did=%s domain=%s reason=send_test_gate_not_passed",
				did, domain.Domain)
			return &WarmupResult{}, nil
		}
	}

	// Pre-flight DKIM DNS verification (#415): refuse to send warmup
	// emails if the domain's DNS records don't match the stored keys.
	// Sending with mismatched DKIM burns shared IP reputation.
	if domain.DKIMKeys != nil {
		dnsCheck := CheckDKIMDNS(ctx, domain.Domain, domain.DKIMKeys)
		if !dnsCheck.Healthy() {
			return nil, fmt.Errorf("DKIM DNS mismatch for %s (rsa_ok=%v ed_ok=%v rsa_err=%s ed_err=%s) — update DNS records before warmup",
				domain.Domain, dnsCheck.RSAMatch, dnsCheck.EdMatch, dnsCheck.RSAError, dnsCheck.EdError)
		}
	}

	templates := warmupTemplates()
	result := &WarmupResult{}

	for i, to := range seeds {
		if w.destinationBreaker != nil && w.destinationBreaker.IsOpen(to) {
			log.Printf("warmup.skipped_breaker: did=%s to=%s reason=destination_circuit_open", did, to)
			continue
		}

		fromLocal := w.fromLocalParts[i%len(w.fromLocalParts)]
		from := fromLocal + "@" + domain.Domain
		tmpl := templates[i%len(templates)]

		msgID := fmt.Sprintf("<%d.warmup@%s>", time.Now().UnixNano(), w.relayDomain)
		msg := buildWarmupMessage(from, to, msgID, tmpl)

		if err := w.requireSafetyPolicy(ctx, member, domain.Domain); err != nil {
			return result, err
		}
		if selected != "" {
			if err := w.checkSelectedWarmupDomain(ctx, domain.Domain); err != nil {
				return result, err
			}
		}
		if err := w.sendMessage(ctx, did, from, to, msgID, msg, tmpl.subject, relaystore.OpWarmupOurDomain, domain); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", to, err))
		} else {
			result.Sent++
		}
	}

	return result, nil
}

// verpReturnPath builds the bounce Return-Path for a warmup send. It uses
// the authenticated signer when configured (so the bounce passes the inbound
// ParseAndVerify gate) and falls back to the legacy unsigned format otherwise.
func (w *WarmupSender) verpReturnPath(did, to string) string {
	if w.verpSigner != nil {
		return w.verpSigner.ReturnPath(did, to, w.relayDomain)
	}
	return VERPReturnPath(did, to, w.relayDomain)
}

func (w *WarmupSender) sendMessage(ctx context.Context, did, from, to, msgID, msg, subject, recordKind string, domain DomainInfo) error {
	verpFrom := w.verpReturnPath(did, to)

	raw := []byte(msg)
	stamped := append([]byte("X-Atmos-Member-Did: "+did+"\r\n"), raw...)
	stamped = PrependFeedbackID(stamped, "transactional", did, domain.Domain)

	signer := NewDualDomainSigner(domain.DKIMKeys, w.operatorKeys, domain.Domain, w.operatorDKIMDomain)
	signed, err := signer.Sign(strings.NewReader(string(stamped)))
	if err != nil {
		return fmt.Errorf("DKIM sign: %w", err)
	}

	entryID := int64(0)
	if w.insertMessage != nil {
		id, err := w.insertMessage(ctx, did, from, to, msgID)
		if err != nil {
			log.Printf("warmup.insert_message: did=%s to=%s error=%v", did, to, err)
		} else {
			entryID = id
		}
	}
	if w.incrSendCount != nil {
		w.incrSendCount(ctx, did)
	}

	// Persist operator warmup sends for dashboard observability. Customer
	// authentication tests deliberately do not enter this ledger: retaining
	// their recipient/member metadata here would duplicate PII, grow without
	// the customer-data retention lifecycle, and leave rows stuck in queued
	// because only warmup delivery IDs are mirrored back to this table.
	//
	// This is FAIL-OPEN and reputation-critical: a persistence error MUST
	// NEVER block or fail an actual warmup send. The send below
	// (queue.Enqueue) proceeds regardless of whether this insert succeeded.
	// The row is keyed by message_id so the delivery handler can flip its status via
	// UpdateWarmupSendStatusByMessageIDBestEffort (the our-domain path
	// carries a real messages row id in entryID, but the warming-record row
	// id is not threaded through the queue, so message_id is the join key).
	w.recordDomainSend(ctx, did, from, to, msgID, subject, recordKind, domain.Domain)

	if err := w.queue.Enqueue(&QueueEntry{
		ID:           entryID,
		From:         verpFrom,
		To:           NewRecipientFromEmail(to),
		Data:         signed,
		MemberDID:    did,
		SenderDomain: domain.Domain,
	}); err != nil {
		return fmt.Errorf("enqueue: %w", err)
	}

	log.Printf("warmup.queued: did=%s from=%s to=%s msg_id=%s", did, from, to, msgID)
	return nil
}

// recordDomainSend persists an operator warmup row. The explicit kind guard
// keeps callers that share the signing/queueing pipeline (notably customer
// domain-authentication tests) out of the warmup ledger by construction.
// FAIL-OPEN by construction: every error
// path logs (the DID is loghashed — no member PII in logs) and returns
// without surfacing the error to the caller, so a persistence failure can
// never block or fail the actual warmup send. Reputation-critical: the send
// itself is the thing that builds reputation; the record is observability.
func (w *WarmupSender) recordDomainSend(ctx context.Context, did, from, to, msgID, subject, kind, senderDomain string) {
	if w.store == nil || kind != relaystore.OpWarmupOurDomain {
		return
	}
	recipientDomain := ""
	if i := strings.LastIndex(to, "@"); i >= 0 && i+1 < len(to) {
		recipientDomain = to[i+1:]
	}
	if _, err := w.store.InsertOperatorWarmupSend(ctx, &relaystore.OperatorWarmupSend{
		MessageID:       msgID,
		Recipient:       to,
		RecipientDomain: recipientDomain,
		SenderDomain:    senderDomain,
		FromAddr:        from,
		Status:          relaystore.OpWarmupQueued,
		CreatedAt:       time.Now().UTC(),
		Subject:         subject,
		Kind:            kind,
		SenderDID:       did,
	}); err != nil {
		// Loghash the DID: a member DID is an identifier that must stay
		// unlinkable across log lines at our scale (per loghash.Member's
		// contract). The recipient is already loghashed by Recipient.
		log.Printf("warmup.record_send_error: did=%s to=%s error=%v",
			loghash.Member(did), loghash.Recipient(to), err)
	}
}

type warmupTemplate struct {
	subject string
	body    string
}

func warmupTemplates() []warmupTemplate {
	return []warmupTemplate{
		{
			subject: "Thursday lunch spot",
			body: "Hey,\r\n\r\n" +
				"Are you free Thursday? I was thinking we could try that new place on 4th. I heard they do a good cubano.\r\n\r\n" +
				"Let me know — I can reserve a table if we go around noon.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "Re: that article you sent",
			body: "Just read through it — really interesting point about how federated systems handle trust differently than centralized ones. " +
				"The section on cooperative infrastructure reminded me of some things we've been thinking about.\r\n\r\n" +
				"Have you seen the follow-up post the author did? I'll dig up the link.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "Weekend plans?",
			body: "Hey,\r\n\r\n" +
				"Any plans this weekend? I was going to do a hike if the weather holds up. The forecast looks decent but you never know around here.\r\n\r\n" +
				"Also — I finally finished that book you recommended. The ending was not what I expected. We should talk about it.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "quick favor",
			body: "Hey, can you send me that recipe you mentioned last time? " +
				"The one with the roasted peppers. I want to try making it this week.\r\n\r\n" +
				"Thanks!\r\n" +
				"Scott",
		},
		{
			subject: "Re: meeting notes",
			body: "Thanks for sending these over. I think the timeline in section 3 is a bit aggressive but everything else looks right to me.\r\n\r\n" +
				"One thought — should we loop in the design team before we commit to the API contract? " +
				"Might save us a round of changes later.\r\n\r\n" +
				"Let me know what you think.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "coffee machine recs",
			body: "I'm finally replacing my old drip machine. Do you still like your Breville? " +
				"I've been going back and forth between that and just getting a simple pour-over setup.\r\n\r\n" +
				"Budget is flexible but I don't want something that takes 20 minutes to clean.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "Saw this and thought of you",
			body: "There's a talk at the library next Tuesday about local history — the speaker is that author who wrote the book about the old rail lines. " +
				"Starts at 7pm. Free admission.\r\n\r\n" +
				"Want to go? I can drive.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "Re: printer issue",
			body: "Try power cycling it — unplug for 30 seconds, then plug back in. " +
				"If that doesn't work, check if there's a firmware update. Mine had the same problem and updating fixed it.\r\n\r\n" +
				"If it's still stuck after that let me know and I'll come take a look.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "Happy birthday!",
			body: "Hope you have a great one today! Any big plans?\r\n\r\n" +
				"We should get dinner sometime this week to celebrate. My treat.\r\n\r\n" +
				"Scott",
		},
		{
			subject: "parking situation tomorrow",
			body: "Heads up — they're doing construction on the south lot tomorrow so we'll need to use the garage on 2nd. " +
				"I'd get there a bit early, it fills up fast.\r\n\r\n" +
				"See you there.\r\n\r\n" +
				"Scott",
		},
	}
}

// SendTestEmail sends a single test email from test@<domain> to
// <recipient> on behalf of the member DID. Uses the
// same DKIM signing + queueing pipeline as warmup sends. The message
// uses a fixed template so the member can't customize the body (spam
// mitigation).
//
// Returns the Message-ID assigned to the outbound message so receiver
// evidence can be correlated to the exact send. Empty string is
// returned alongside the error if the send failed before a message
// was built.
func (w *WarmupSender) SendTestEmail(ctx context.Context, did, domain, recipient string) (string, error) {
	member, err := w.memberLookup(ctx, did)
	if err != nil {
		return "", fmt.Errorf("member lookup: %w", err)
	}
	if member == nil || len(member.Domains) == 0 {
		return "", fmt.Errorf("member %s not found or has no domains", did)
	}
	var domInfo DomainInfo
	found := false
	for _, d := range member.Domains {
		if strings.EqualFold(d.Domain, domain) {
			domInfo = d
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("domain %s not registered for member %s", domain, did)
	}

	if domInfo.DKIMKeys != nil {
		dnsCheck := CheckDKIMDNS(ctx, domInfo.Domain, domInfo.DKIMKeys)
		if !dnsCheck.Healthy() {
			return "", fmt.Errorf("DKIM DNS mismatch for %s — update DNS records before sending", domInfo.Domain)
		}
	}

	from := "test@" + domInfo.Domain
	msgID := fmt.Sprintf("<%d.test-send@%s>", time.Now().UnixNano(), w.relayDomain)
	tmpl := warmupTemplate{
		subject: "Test from " + domInfo.Domain,
		body: "This email was sent from " + domInfo.Domain + " through comail.\r\n" +
			"If it landed in your inbox and not spam, your authentication is\r\n" +
			"working. Head back to your dashboard to confirm the receiver\r\n" +
			"check shows a green mark for this address.\r\n" +
			"\r\n" +
			"If it landed in spam, mark it \"not spam\" (this trains the\r\n" +
			"receiver), then check your DKIM, SPF, and DMARC DNS records\r\n" +
			"on your dashboard. New domains often need a send or two before\r\n" +
			"receivers trust them.\r\n" +
			"\r\n" +
			"  From:      test@" + domInfo.Domain + "\r\n" +
			"  Relay:     " + w.relayDomain + "\r\n" +
			"  DKIM key:  " + domInfo.DKIMSelector + "._domainkey." + domInfo.Domain + "\r\n" +
			"\r\n" +
			"Replies to this address are not monitored.\r\n",
	}
	msg := buildWarmupMessage(from, recipient, msgID, tmpl)
	if err := w.requireSafetyPolicy(ctx, member, domInfo.Domain); err != nil {
		return "", err
	}
	if err := w.sendMessage(ctx, did, from, recipient, msgID, msg, tmpl.subject, relaystore.OpDomainAuthTest, domInfo); err != nil {
		return "", err
	}
	return msgID, nil
}

func buildWarmupMessage(from, to, msgID string, t warmupTemplate) string {
	return strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: " + t.subject,
		"Message-ID: " + msgID,
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		t.body,
	}, "\r\n")
}

// operatorWarmupDID is the synthetic identity the shared-platform batch lane
// (SendOperatorBatch) attributes its sends to. It never reaches memberLookup
// (the shared-platform path bypasses member resolution entirely), but the
// message-store, send-count, and VERP-return-path call sites all want a
// DID-shaped string so they can label their rows. Using a `did:operator:`
// namespace makes the synthetic origin obvious in logs and metrics — never
// mistaken for a real PLC DID, and it's what isSharedPlatformWarmupDID matches
// to route the delivery result to handleSharedPlatformWarmup.
const operatorWarmupDID = "did:operator:comail-at-warmup"

// SendOperatorBatch warms the shared-platform domain (the operator
// relay domain) directly, without going through the our-domain drip
// path. It uses the same seed addresses and queue, signs operator-only
// (single-domain DKIM, no dual signature, no per-DID secondary domain),
// and skips the memberLookup, pause, and eligibility gates that
// protect owned DID sending domains rather than the shared platform.
//
// This keeps the shared-platform domain's reputation warm to the seed
// addresses without touching the transactional-send path.
//
// It returns a WarmupResult with per-recipient sent and failed counts.
// Errors from the seed loop are aggregated into result.Errors so a
// slow MX does not fail the whole batch.
func (w *WarmupSender) SendOperatorBatch(ctx context.Context) (*WarmupResult, error) {
	if w.operatorDKIMDomain == "" {
		return nil, fmt.Errorf("operator DKIM domain not configured")
	}
	if err := w.requireOwnedSenderDomain(w.operatorDKIMDomain); err != nil {
		log.Printf("opwarmup.blocked_unowned_domain: domain=%s", w.operatorDKIMDomain)
		return nil, err
	}
	seeds, err := w.activeSeedAddresses(ctx)
	if err != nil {
		return nil, err
	}
	if len(seeds) == 0 {
		return nil, fmt.Errorf("no warmup seed addresses configured")
	}
	if w.operatorKeys == nil {
		return nil, fmt.Errorf("operator DKIM keys not configured")
	}
	fromLocalParts := w.fromLocalParts
	if len(fromLocalParts) == 0 {
		fromLocalParts = []string{"scott"}
	}
	templates := warmupTemplates()
	result := &WarmupResult{}
	signer := NewDKIMSigner(w.operatorKeys, w.operatorDKIMDomain)

	for i, to := range seeds {
		if w.destinationBreaker != nil && w.destinationBreaker.IsOpen(to) {
			log.Printf("opwarmup.skipped_breaker: to=%s reason=destination_circuit_open", to)
			continue
		}

		fromLocal := fromLocalParts[i%len(fromLocalParts)]
		from := fromLocal + "@" + w.operatorDKIMDomain
		tmpl := templates[i%len(templates)]

		msgID := fmt.Sprintf("<%d.opwarmup@%s>", time.Now().UnixNano(), w.relayDomain)
		msg := buildWarmupMessage(from, to, msgID, tmpl)

		if err := w.sendOperatorMessage(ctx, signer, from, to, msgID, msg, tmpl.subject); err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", to, err))
		} else {
			result.Sent++
		}
	}

	return result, nil
}

// sendOperatorMessage is the shared-platform counterpart to sendMessage (the
// our-domain drip path's send). Single-domain DKIM sign with operator keys,
// queue with the synthetic operator DID so the queue's per-DID accounting
// doesn't conflate warming messages with member sends. Skips
// insertMessage/incrSendCount — those tables are keyed on real member DIDs
// and the shared-platform synthetic identity isn't a member.
//
// When a store is wired, this method persists a row in operator_warmup_sends
// before enqueueing and sets QueueEntry.ID to that row's id so the delivery
// handler can update status without needing Message-ID parsing. The subject
// is stored so the dashboard's "who's sending what to whom" view can show
// it for reply-tracking. kind is shared_platform (the shared-platform domain
// sends from the relay's shared outbound IP).
func (w *WarmupSender) sendOperatorMessage(ctx context.Context, signer *DKIMSigner, from, to, msgID, msg, subject string) error {
	verpFrom := w.verpReturnPath(operatorWarmupDID, to)

	raw := []byte(msg)
	stamped := append([]byte("X-Atmos-Member-Did: "+operatorWarmupDID+"\r\n"), raw...)
	stamped = PrependFeedbackID(stamped, "transactional", operatorWarmupDID, w.operatorDKIMDomain)

	signed, err := signer.Sign(strings.NewReader(string(stamped)))
	if err != nil {
		return fmt.Errorf("DKIM sign: %w", err)
	}

	entry := &QueueEntry{
		From:         verpFrom,
		To:           NewRecipientFromEmail(to),
		Data:         signed,
		MemberDID:    operatorWarmupDID,
		SenderDomain: w.operatorDKIMDomain,
	}

	if w.store != nil {
		recipientDomain := ""
		if i := strings.LastIndex(to, "@"); i >= 0 && i+1 < len(to) {
			recipientDomain = to[i+1:]
		}
		id, err := w.store.InsertOperatorWarmupSend(ctx, &relaystore.OperatorWarmupSend{
			MessageID:       msgID,
			Recipient:       to,
			RecipientDomain: recipientDomain,
			SenderDomain:    w.operatorDKIMDomain,
			FromAddr:        from,
			Status:          relaystore.OpWarmupQueued,
			CreatedAt:       time.Now().UTC(),
			Subject:         subject,
			Kind:            relaystore.OpWarmupSharedPlatform,
		})
		if err != nil {
			log.Printf("opwarmup.insert_send: to=%s error=%v", loghash.Recipient(to), err)
		} else {
			entry.ID = id
		}
	}

	if err := w.queue.Enqueue(entry); err != nil {
		return fmt.Errorf("enqueue: %w", err)
	}

	log.Printf("opwarmup.queued: from=%s to=%s msg_id=%s", from, to, msgID)
	return nil
}
