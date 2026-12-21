// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-smtp"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

var errInvalidPDSSender = errors.New("invalid PDS sender")

// The private Inbox call supplies the active mailbox independently of the PDS record.
func pdsInboxSender(sender string, verified []string) (bool, error) {
	at := strings.LastIndexByte(sender, '@')
	hosted := at > 0 && strings.EqualFold(sender[at+1:], "comail.at")
	if !hosted && len(verified) == 0 {
		return false, nil
	}
	if !hosted || len(verified) != 1 || verified[0] != sender {
		return false, errInvalidPDSSender
	}
	return true, nil
}

func pdsPermanentError(err error) bool {
	var response *smtp.SMTPError
	var policy *memberSafetyPolicyError
	return errors.Is(err, relaystore.ErrInboxSenderSuspended) || (errors.As(err, &policy) && !policy.temporary) ||
		errors.Is(err, errInvalidPDSSender) || errors.Is(err, relaystore.ErrPDSAccountingUnavailable) ||
		(errors.As(err, &response) && response.Code >= 500 && response.Code < 600)
}

func pdsUnsentOutcomes(recipients []string, err error) []pdsOutcome {
	status := "retry"
	if pdsPermanentError(err) {
		status = "failed"
	}
	outcomes := make([]pdsOutcome, len(recipients))
	for i, recipient := range recipients {
		outcomes[i] = pdsOutcome{Recipient: recipient, Status: status}
	}
	return outcomes
}

type pdsDeliveryRequest struct {
	ActorDID      string   `json:"actorDid"`
	TargetDigest  string   `json:"targetDigest"`
	OperationID   string   `json:"operationId"`
	RequestDigest string   `json:"requestDigest"`
	Attempt       uint32   `json:"attempt"`
	Recipients    []string `json:"recipients"`
}

// pdsSubmissionWriteTimeout covers claim, a full SMTP delivery (up to two
// minutes) and the PDS result write. The public server's 10 second write
// timeout would drop the answer after Relay already delivered the message.
const pdsSubmissionWriteTimeout = 5 * time.Minute

func (h *submissionHandler) HandlePDSSubmission(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(pdsSubmissionWriteTimeout))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.pdsHost == nil || h.pdsInboxIssuer == "" || h.serviceAuth == nil || h.cfg != nil && h.cfg.IsStaging() {
		http.Error(w, "PDS delivery unavailable", http.StatusServiceUnavailable)
		return
	}
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		http.Error(w, "authentication failed", http.StatusTooManyRequests)
		return
	}
	if h.authenticatePDSRequest(r) != nil {
		h.authThrottle.RecordFailure(ip)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	h.authThrottle.Reset(ip)
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input pdsDeliveryRequest
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !didpkg.Valid(input.ActorDID) || input.OperationID == "" || input.RequestDigest == "" || input.TargetDigest == "" || input.Attempt == 0 || input.Attempt > 5 || len(input.Recipients) == 0 || len(input.Recipients) > 100 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	seen := map[string]bool{}
	for _, recipient := range input.Recipients {
		a, err := mail.ParseAddress(recipient)
		if err != nil || a.Name != "" || a.Address != recipient || seen[recipient] {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		seen[recipient] = true
	}
	member, sharedSigner, err := h.lookupPDSActor(r.Context(), input.ActorDID, r.Header.Values("X-Comail-Inbox-Mailbox"))
	if err != nil || member == nil || member.DID != input.ActorDID {
		h.writePDSSenderError(w, err)
		return
	}
	var declaredSender, heldActor string
	declared := r.Header.Values("X-Comail-Inbox-Sender")
	if len(declared) != 0 {
		address, err := mail.ParseAddress(declared[0])
		if len(declared) != 1 || err != nil || address.Name != "" || address.Address != declared[0] || strings.LastIndexByte(address.Address, '@') < 1 {
			http.Error(w, "invalid sender", http.StatusBadRequest)
			return
		}
		declaredSender = address.Address
	}
	domain := recipientDomain(declaredSender)
	if sharedSigner {
		heldActor = input.ActorDID
		// Older Inbox releases omit the sender. Hold conservatively until
		// they can tell us whether this operation uses the shared domain.
		if domain == "" {
			domain = "comail.at"
		}
	}
	beforeClaim := func(ctx context.Context) error {
		return h.checkInboxSendingPause(ctx, heldActor, domain)
	}
	claim := pdsClaim{TargetDigest: input.TargetDigest, OperationID: input.OperationID, RequestDigest: input.RequestDigest, Attempt: input.Attempt, Recipients: input.Recipients}
	var accounting *pdsAccounting
	var submissionErr error
	prepare := func(ctx context.Context) error {
		prepared, err := h.store.PreparePDSAccounting(ctx, input.ActorDID, input.OperationID, input.Attempt, input.Recipients)
		if err != nil {
			return relaystore.ErrPDSAccountingUnavailable
		}
		accounting = &pdsAccounting{actor: input.ActorDID, operation: input.OperationID, entries: make(map[string]relaystore.PDSAccountingEntry, len(prepared))}
		for _, entry := range prepared {
			accounting.entries[entry.Recipient] = entry
		}
		return nil
	}
	results, err := runPDSAttemptWithPreparation(r.Context(), h.pdsHost, input.ActorDID, claim, beforeClaim, prepare, func(ctx context.Context, state pdsState, raw []byte) ([]pdsOutcome, error) {
		if declaredSender != "" && state.Intent.Sender != declaredSender {
			return pdsUnsentOutcomes(input.Recipients, errInvalidPDSSender), nil
		}
		address, err := mail.ParseAddress(state.Intent.Sender)
		if err != nil || address.Name != "" || address.Address != state.Intent.Sender {
			return pdsUnsentOutcomes(input.Recipients, errInvalidPDSSender), nil
		}
		at := strings.LastIndexByte(address.Address, '@')
		if at < 1 {
			return pdsUnsentOutcomes(input.Recipients, errInvalidPDSSender), nil
		}
		hosted, err := pdsInboxSender(address.Address, r.Header.Values("X-Comail-Inbox-Mailbox"))
		member, sharedSigner, alias := member, sharedSigner, false
		if err != nil && sharedSigner && h.inboxAliasSenders != nil && !strings.EqualFold(address.Address[at+1:], "comail.at") {
			// An Inbox member sends as an alias only on Inbox's answer, and Relay
			// signs it only with keys scoped to the same DID and domain.
			member, err = h.inboxAliasMember(ctx, input.ActorDID, address.Address)
			sharedSigner, alias = false, err == nil
		}
		if err != nil {
			return pdsUnsentOutcomes(input.Recipients, err), nil
		}
		// Alias sends use the member's domain limits and warming.
		if alias && h.inboxDomainSigning != nil {
			claim, err := h.store.InboxDomainClaim(ctx, input.ActorDID, strings.ToLower(address.Address[at+1:]))
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return pdsUnsentOutcomes(input.Recipients, errInboxAliasSenderRefused), nil
				}
				return pdsUnsentOutcomes(input.Recipients, errInboxAliasSenderUnavailable), nil
			}
			accounting.inboxDomainClaim = claim
			accounting.inboxSender = address.Address
		}
		accounting.hosted = hosted
		plans := r.Header.Values("X-Comail-Inbox-Plan")
		accounting.paidInboxPlan = hosted && len(plans) == 1 && (plans[0] == "pro" || plans[0] == "ultimate")
		var matched *relay.DomainInfo
		for i := range member.Domains {
			if strings.EqualFold(member.Domains[i].Domain, address.Address[at+1:]) {
				matched = &member.Domains[i]
				break
			}
		}
		if matched == nil {
			return pdsUnsentOutcomes(input.Recipients, errInvalidPDSSender), nil
		}
		actor := buildSendAuthMember(member, matched)
		labelOwner := actor.DID
		if accounting.inboxDomainClaim != "" {
			labelOwner = h.cfg.PDSHostedDomainOwner
		}
		if sharedSigner {
			first, err := h.store.InboxDeliverySender(ctx, actor.DID)
			if err != nil {
				return pdsUnsentOutcomes(input.Recipients, err), nil
			}
			actor.CreatedAt = first
			labelOwner = h.cfg.PDSHostedDomainOwner
			accounting.sharedSigner = true
		}
		if err := h.checkWithLabelOwner(ctx, actor, address.Address, input.Recipients[0], true, labelOwner); err != nil {
			return pdsUnsentOutcomes(input.Recipients, err), nil
		}
		// A local recipient gets the same bytes on every attempt: the PDS copy
		// without blind-recipient headers and without per-attempt signatures.
		var localRaw []byte
		if sharedSigner && h.inboxLocalDeliveries != nil {
			localRaw, _ = pdsSMTPMessage(raw)
			defer clear(localRaw)
		}
		deliveries, err := h.acceptPDSWithAccounting(ctx, actor, address.Address, input.Recipients, raw, func(ctx context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
			entry.DSNNotify = make([]string, len(state.Intent.DSNNotify))
			for i, value := range state.Intent.DSNNotify {
				entry.DSNNotify[i] = strings.ToUpper(value)
			}
			if sharedSigner {
				return h.queue.DeliverInboxLocalPDS(ctx, entry, h.inboxLocalDelivery(accounting, input.RequestDigest, input.Attempt, localRaw))
			}
			if alias {
				entry.InboxSigningClaim = accounting.inboxDomainClaim
				entry.InboxSigningSelector = actor.DKIMKeys.Selector
				return h.queue.DeliverInboxAliasPDS(ctx, entry)
			}
			return h.queue.DeliverPDS(ctx, entry)
		}, accounting)
		if err != nil {
			submissionErr = err
			return pdsUnsentOutcomes(input.Recipients, err), nil
		}
		outcomes := make([]pdsOutcome, len(deliveries))
		for i, result := range deliveries {
			outcomes[i] = pdsDeliveryOutcome(input.Recipients[i], result)
		}
		return outcomes, nil
	})
	if err != nil {
		if errors.Is(err, relay.ErrSendingPaused) {
			w.Header().Set("Retry-After", "60")
			w.Header().Set("X-Comail-Inbox-Sending-Paused", "true")
			http.Error(w, "Sending is temporarily paused. The message stays in the outbox.", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "PDS delivery not confirmed", http.StatusServiceUnavailable)
		return
	}
	// Waiting hints belong to the Inbox response, not the PDS result protocol.
	type submissionOutcome struct {
		pdsOutcome
		Reason     string `json:"reason,omitempty"`
		RetryAfter string `json:"retryAfter,omitempty"`
	}
	outcomes := make([]submissionOutcome, len(results))
	var limit *relay.RateLimitError
	reasons := r.Header.Values("X-Comail-Inbox-Send-Reasons")
	warming := len(reasons) == 1 && reasons[0] == "1" && errors.As(submissionErr, &limit) &&
		(limit.Tier == relay.TierWarming || limit.Tier == relay.TierRamping) &&
		(limit.LimitType == "hourly" || limit.LimitType == "daily" || limit.LimitType == "domain_hourly" || limit.LimitType == "domain_daily")
	for i, result := range results {
		outcomes[i].pdsOutcome = result
		if warming && result.Status == "retry" {
			outcomes[i].Reason = "sending_warmup"
			outcomes[i].RetryAfter = limit.RetryAfter.UTC().Format(time.RFC3339)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Outcomes []submissionOutcome `json:"outcomes"`
	}{outcomes})
}

func (h *submissionHandler) HandlePDSCapabilities(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.pdsHost == nil || h.pdsInboxIssuer == "" || h.serviceAuth == nil || h.cfg != nil && h.cfg.IsStaging() {
		http.Error(w, "PDS delivery unavailable", http.StatusServiceUnavailable)
		return
	}
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		http.Error(w, "authentication failed", http.StatusTooManyRequests)
		return
	}
	if h.authenticatePDSRequestFor(r, pdsCapabilitiesMethod) != nil {
		h.authThrottle.RecordFailure(ip)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	h.authThrottle.Reset(ip)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		ActorDID     string `json:"actorDid"`
		TargetDigest string `json:"targetDigest"`
	}
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || !didpkg.Valid(request.ActorDID) || request.TargetDigest == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	member, sharedSigner, err := h.lookupPDSActor(r.Context(), request.ActorDID, r.Header.Values("X-Comail-Inbox-Mailbox"))
	if err != nil || member == nil || member.DID != request.ActorDID {
		h.writePDSSenderError(w, err)
		return
	}
	if !h.queue.ReadyForPDS() {
		http.Error(w, "PDS delivery unavailable", http.StatusServiceUnavailable)
		return
	}
	target, err := h.pdsHost.resolve(r.Context(), request.ActorDID)
	if err != nil || target.RepoDID != request.ActorDID || pdsTargetDigest(target) != request.TargetDigest {
		http.Error(w, "PDS delivery unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// aliasSenders means only that the feature is on for an Inbox mailbox, and it
	// is omitted while off. Inbox still decides each alias, and Relay still
	// requires signing keys for the same DID and domain.
	_ = json.NewEncoder(w).Encode(struct {
		Version          int  `json:"version"`
		NativeSubmission bool `json:"nativeSubmission"`
		AliasSenders     bool `json:"aliasSenders,omitempty"`
	}{1, true, sharedSigner && h.inboxAliasSenders != nil})
}

func (h *submissionHandler) writePDSSenderError(w http.ResponseWriter, err error) {
	if err != nil && !pdsPermanentError(err) {
		http.Error(w, "mailbox state unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Error(w, "mailbox unavailable", http.StatusForbidden)
}
