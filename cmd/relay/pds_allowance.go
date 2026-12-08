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

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type sendingAllowanceWindow struct {
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	ResetAt   time.Time `json:"resetAt"`
}

func (h *submissionHandler) HandlePDSSendingAllowance(w http.ResponseWriter, r *http.Request) {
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
	if h.authenticatePDSRequestFor(r, pdsAllowanceMethod) != nil {
		h.authThrottle.RecordFailure(ip)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	h.authThrottle.Reset(ip)
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		ActorDID string `json:"actorDid"`
		Sender   string `json:"sender"`
	}
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !didpkg.Valid(input.ActorDID) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	address, err := mail.ParseAddress(input.Sender)
	if err != nil || address.Name != "" || address.Address != input.Sender || strings.LastIndexByte(input.Sender, '@') < 1 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	// Sender checks must not record a send rejection or queue alerts for a read.
	reader := *h
	reader.memberHealth, reader.metrics = nil, nil
	member, sharedSigner, err := reader.lookupPDSActor(ctx, input.ActorDID, r.Header.Values("X-Comail-Inbox-Mailbox"))
	if err != nil || member == nil || member.DID != input.ActorDID {
		h.writePDSSenderError(w, err)
		return
	}
	hosted, err := pdsInboxSender(input.Sender, r.Header.Values("X-Comail-Inbox-Mailbox"))
	domain := input.Sender[strings.LastIndexByte(input.Sender, '@')+1:]
	alias := false
	if err != nil && sharedSigner && h.inboxAliasSenders != nil && !strings.EqualFold(domain, "comail.at") {
		if h.inboxDomainSigning != nil {
			_, err = h.store.InboxDomainClaim(ctx, input.ActorDID, strings.ToLower(domain))
			if errors.Is(err, sql.ErrNoRows) {
				err = errInboxAliasSenderRefused
			}
			if err == nil {
				first, ageErr := h.inboxSenderAgeForAllowance(ctx, input.ActorDID)
				if ageErr != nil {
					err = ageErr
				} else {
					member, err = h.inboxDomainMemberInfo(ctx, input.ActorDID, strings.ToLower(domain), first)
				}
			}
		} else {
			member, err = h.Lookup(ctx, input.ActorDID)
		}
		sharedSigner = false
		alias = true
	}
	if err != nil {
		h.writePDSSenderError(w, err)
		return
	}
	if member == nil || member.DID != input.ActorDID {
		h.writePDSSenderError(w, errInvalidPDSSender)
		return
	}
	var matched *relay.DomainInfo
	for i := range member.Domains {
		if strings.EqualFold(member.Domains[i].Domain, domain) {
			matched = &member.Domains[i]
			break
		}
	}
	if matched == nil {
		h.writePDSSenderError(w, errInvalidPDSSender)
		return
	}
	if alias {
		if err := authorizeInboxAliasSender(ctx, h.inboxAliasSenders, input.ActorDID, input.Sender); err != nil {
			h.writePDSSenderError(w, err)
			return
		}
	}
	actor := buildSendAuthMember(member, matched)
	plans := r.Header.Values("X-Comail-Inbox-Plan")
	accounting := &pdsAccounting{hosted: hosted, sharedSigner: sharedSigner, paidInboxPlan: hosted && len(plans) == 1 && (plans[0] == "pro" || plans[0] == "ultimate")}
	if sharedSigner {
		actor.CreatedAt, err = h.inboxSenderAgeForAllowance(ctx, actor.DID)
		if err != nil {
			h.writePDSSenderError(w, err)
			return
		}
	}
	var policy *relay.LabelPolicy
	if h.ospreyEnforcer != nil {
		policy, err = h.ospreyEnforcer.GetPolicyAuthoritative(ctx, actor.DID)
		if err != nil {
			h.writePDSSenderError(w, err)
			return
		}
	}

	now := time.Now().UTC()
	hourly, daily, _, domHourly, domDaily, _ := h.sendingLimits(actor, accounting, policy, now)
	counter := actor.DID
	if hosted {
		counter = relaystore.InboxRateCounterKey(actor.DID)
	}
	counts, err := h.store.GetSendRateCounts(ctx, counter, actor.Domain, now)
	if err != nil {
		h.writePDSSenderError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		ActorDID string                 `json:"actorDid"`
		Sender   string                 `json:"sender"`
		Hourly   sendingAllowanceWindow `json:"hourly"`
		Daily    sendingAllowanceWindow `json:"daily"`
	}{input.ActorDID, input.Sender,
		sendingAllowanceWindow{min(hourly, domHourly), max(0, min(hourly-counts.Hourly, domHourly-counts.DomainHourly)), now.Truncate(time.Hour).Add(time.Hour)},
		sendingAllowanceWindow{min(daily, domDaily), max(0, min(daily-counts.Daily, domDaily-counts.DomainDaily)), now.Truncate(24 * time.Hour).Add(24 * time.Hour)},
	})
}

func (h *submissionHandler) inboxSenderAgeForAllowance(ctx context.Context, actor string) (time.Time, error) {
	first, err := h.store.InboxDeliverySenderAge(ctx, actor)
	if errors.Is(err, sql.ErrNoRows) {
		// A mailbox without a first send is still in its first warming window.
		return time.Now().UTC(), nil
	}
	return first, err
}
