// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func (r *Runtime) GetMemberSendingHealth(ctx context.Context, memberDID string) (*appcontrol.MemberSendingHealth, error) {
	if !did.Valid(memberDID) {
		return nil, appcontrol.ErrInvalid
	}
	store := r.options.Store
	if store == nil {
		return nil, appcontrol.ErrUnavailable
	}
	account, err := store.GetMemberPolicyContext(ctx, memberDID, "")
	if errors.Is(err, sql.ErrNoRows) {
		return nil, appcontrol.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	mail, err := store.GetMemberMailState(ctx, memberDID)
	if err != nil {
		return nil, err
	}
	out := &appcontrol.MemberSendingHealth{
		Status: account.Status, AccountClass: account.AccountClass,
		Domains: make(map[string]appcontrol.DomainSendingHealth, len(mail.Domains)),
	}
	if account.Status != relaystore.StatusActive {
		reason := account.SuspendReason
		if reason == "" {
			reason = "Member status is " + account.Status + "."
		}
		out.Gates = append(out.Gates, sendingGate("account_inactive", reason, "Account and Relay state", true))
	}
	if account.DeletionPending {
		out.Gates = append(out.Gates, sendingGate("pending_deletion", "Account deletion is in progress.", "Accounts", true))
	}
	if len(mail.Domains) == 0 {
		out.Gates = append(out.Gates, sendingGate("no_owned_domains", "This account has no enrolled sending domains.", "Accounts", true))
	}
	var policy *relay.LabelPolicy
	if r.options.OspreyPolicy != nil {
		policy, err = r.options.OspreyPolicy(ctx, memberDID)
		if err != nil || policy == nil {
			out.Gates = append(out.Gates, sendingGate("osprey_unavailable", "Relay could not load an enforced policy.", "Osprey", true))
		} else {
			out.Gates = append(out.Gates, ospreySendingGates(policy, account.AccountClass)...)
		}
	}
	if r.options.Labels != nil {
		allowed, err := r.options.Labels.CheckLabels(ctx, memberDID, account.SendCount)
		switch {
		case err != nil:
			out.Gates = append(out.Gates, sendingGate("label_unavailable", "Relay could not verify sending permission.", "Labeler", true))
		case !allowed:
			out.Gates = append(out.Gates, sendingGate("label_denied", "The account lacks the required sending label.", "Labeler", true))
		}
	}

	var submissionGates map[string][]appcontrol.SendingGate
	if r.options.SendingGates != nil && account.Status == relaystore.StatusActive && !account.DeletionPending {
		submissionGates, err = r.options.SendingGates(ctx, memberDID, policy)
		if err != nil {
			out.Gates = append(out.Gates, sendingGate("submission_check_unavailable", "Relay could not check domain and quota gates.", "Relay submission", true))
		}
	}
	since := time.Now().UTC().Add(-7 * 24 * time.Hour)
	for domain, state := range mail.Domains {
		d := appcontrol.DomainSendingHealth{
			PausedAt: state.PausedAt, PauseReason: state.PauseReason, PauseRecorded: state.PauseRecorded,
			Gates: submissionGates[domain],
		}
		if !state.Ready {
			d.Gates = append(d.Gates, sendingGate("domain_not_ready", "The current domain enrollment has no matching Relay signing state.", "Accounts and Relay", true))
		}
		if state.PauseRecorded {
			reason := state.PauseReason
			if reason == "" {
				reason = "A reputation pause is recorded for this domain."
			}
			gate := sendingGate("domain_paused", reason, "Relay domain state", !state.PausedAt.IsZero())
			gate.Since = state.PausedAt
			d.Gates = append(d.Gates, gate)
		}
		d.CanSend = !(hasSendingBlock(out.Gates) || hasSendingBlock(d.Gates))
		d.Activity, err = store.GetSendingActivity(ctx, memberDID, domain, since)
		if err != nil {
			return nil, err
		}
		d.Notifications, err = store.DomainHealthNotifications(ctx, memberDID, domain, state.PausedAt)
		if err != nil {
			return nil, err
		}
		out.Domains[domain] = d
	}
	profile, err := store.GetSentinelProfile(ctx, memberDID)
	if err != nil && !errors.Is(err, relaystore.ErrSentinelProfileNotFound) {
		return nil, err
	}
	if profile != nil {
		out.SentinelTier = profile.Tier
	}
	out.Alerts, err = store.ListSentinelAlerts(ctx, relaystore.SentinelAlertFilter{MemberDID: memberDID, ActiveOnly: true, Limit: 20})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func sendingGate(code, explanation, source string, blocks bool) appcontrol.SendingGate {
	return appcontrol.SendingGate{Code: code, Explanation: explanation, Source: source, Blocks: blocks}
}

func hasSendingBlock(gates []appcontrol.SendingGate) bool {
	for _, gate := range gates {
		if gate.Blocks {
			return true
		}
	}
	return false
}

func ospreySendingGates(policy *relay.LabelPolicy, accountClass string) []appcontrol.SendingGate {
	var gates []appcontrol.SendingGate
	const source = "Osprey"
	if policy.Suspended {
		gates = append(gates, sendingGate("osprey_auto_suspended", "Osprey suspended sending for this account.", source, true))
	}
	for _, label := range []struct {
		active       bool
		code, reason string
	}{
		{policy.DomainSpraySuspended, "osprey_domain_spray_suspended", "Osprey detected unusual recipient domain spread."},
		{policy.ContentSpraySuspended, "osprey_content_spray_extreme", "Osprey detected repeated content across many recipients."},
	} {
		if label.active {
			enforced := relay.PolicyBlocksAccount(&relay.LabelPolicy{DomainSpraySuspended: true}, accountClass)
			reason := label.reason
			if !enforced {
				reason += " This account has the enterprise exception."
			}
			gates = append(gates, sendingGate(label.code, reason, source, enforced))
		}
	}
	if policy.HourlyLimitMultiplier > 0 && policy.HourlyLimitMultiplier < 1 {
		gates = append(gates, sendingGate("osprey_burst_warming", "Osprey lowered the hourly limit.", source, false))
	}
	return gates
}

func (r *Runtime) UnpauseSendingDomain(ctx context.Context, memberDID, domain string, pausedAt time.Time, previousReason, reason, actor string) error {
	reason = strings.TrimSpace(reason)
	if !did.Valid(memberDID) || !did.Valid(actor) || domain == "" || pausedAt.IsZero() || reason == "" || len(reason) > 2000 {
		return appcontrol.ErrInvalid
	}
	if r.options.Store == nil {
		return appcontrol.ErrUnavailable
	}
	err := r.options.Store.UnpauseDomainAudited(ctx, memberDID, domain, pausedAt, previousReason, actor, reason)
	if errors.Is(err, relaystore.ErrDomainPauseChanged) {
		return appcontrol.ErrConflict
	}
	return err
}
