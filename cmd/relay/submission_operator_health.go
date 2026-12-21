// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func (h *submissionHandler) operatorSendingGates(ctx context.Context, did string, policy *relay.LabelPolicy) (map[string][]appcontrol.SendingGate, error) {
	member, err := h.Lookup(ctx, did)
	if err != nil || member == nil {
		return nil, err
	}
	out := make(map[string][]appcontrol.SendingGate, len(member.Domains))
	now := time.Now().UTC()
	for i := range member.Domains {
		domain := &member.Domains[i]
		m := buildSendAuthMember(member, domain)
		hourly, daily, _, domHourly, domDaily, tier := h.sendingLimits(m, nil, policy, now)
		gates := []appcontrol.SendingGate{{
			Code: "warming_limits", Source: "Relay submission",
			Explanation: fmt.Sprintf("Domain tier %s has limits of %d per hour and %d per day. Account limits are %d per hour and %d per day.", tier, domHourly, domDaily, hourly, daily),
		}}
		for _, err := range []error{
			h.rateLimiter.CheckDomainWarming(ctx, did, domain.Domain, domHourly, domDaily),
			h.rateLimiter.Check(ctx, did, member.Plan, hourly, daily),
		} {
			if err == nil {
				continue
			}
			var limit *relay.RateLimitError
			if !errors.As(err, &limit) {
				return nil, err
			}
			gates = append(gates, appcontrol.SendingGate{Code: "rate_limit_" + limit.LimitType,
				Explanation: fmt.Sprintf("The %s limit of %d was reached. Retry after %s.", limit.LimitType, limit.Limit, limit.RetryAfter.Format(time.RFC3339)),
				Source:      "Relay quota", Blocks: true})
		}
		if domain.Domain == "comail.at" {
			pause, err := h.store.GetInboxSendingPause(ctx, "")
			if err != nil {
				return nil, err
			}
			if pause.Paused {
				gates = append(gates, appcontrol.SendingGate{Code: "shared_sending_paused", Explanation: "Sending from the shared Inbox domain is paused.", Source: "Relay Inbox sending state", Blocks: true, Since: pause.ChangedAt})
			}
		}
		control := appcontrol.SendingGate{Source: "Relay domain control", Blocks: true}
		if h.domainControlVerifier == nil {
			control.Code, control.Explanation = "domain_control_unavailable", "Relay cannot verify current domain control."
		} else {
			verifyCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			verified, _, err := h.domainControlVerifier.Verify(verifyCtx, did, domain.Domain)
			cancel()
			switch {
			case err != nil:
				control.Code, control.Explanation = "domain_control_unavailable", "Relay could not verify current domain control."
			case !verified:
				control.Code, control.Explanation = "domain_control_invalid", "The domain must prove current control for this account."
			}
		}
		if control.Code != "" {
			gates = append(gates, control)
		}
		if h.smtpDNSGate != nil {
			dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := h.smtpDNSGate.CheckDomain(dnsCtx, domain)
			cancel()
			if err != nil {
				gates = append(gates, appcontrol.SendingGate{Code: "smtp_dns_verification_failed", Explanation: "SMTP sending is blocked until Relay can verify the domain's SPF and DKIM records.", Source: "Relay SMTP DNS check"})
			}
		}
		if h.dkimDNSCache != nil && domain.DKIMKeys != nil {
			dkimCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			healthy, _ := h.dkimDNSCache.Check(dkimCtx, domain.Domain, domain.DKIMKeys)
			cancel()
			if !healthy {
				gates = append(gates, appcontrol.SendingGate{Code: "dkim_dns_mismatch", Explanation: "The domain's DKIM records do not match the keys held by Relay.", Source: "Relay DKIM check", Blocks: true})
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out[domain.Domain] = gates
	}
	return out, nil
}
