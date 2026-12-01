// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"fmt"
	"net/http"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// CanAddDomain applies the same status and domain capacity policy as enrollment.
func CanAddDomain(member *relaystore.Member, domainCount, pendingCount int) (ok bool, msg, target string) {
	if member == nil {
		return false, "Your account isn't set up yet. Sign up first.", "/signup"
	}
	switch member.Status {
	case relaystore.StatusNoDomain, relaystore.StatusActive:
	case relaystore.StatusEmailUnverified:
		return false, "Verify your email before adding a domain. Check your inbox for the verification link.", "/account"
	case relaystore.StatusPending:
		return false, "Your account is awaiting operator approval. You'll be able to add additional domains once it's active.", "/account"
	case relaystore.StatusSuspended:
		return false, "Your account is suspended. Contact the operator if you believe this is in error.", "/account"
	default:
		return false, fmt.Sprintf("Your account state (%s) doesn't permit adding a domain right now.", member.Status), "/account"
	}
	// Use the same domain-cap resolver as enrollment so UI and API limits agree.
	cap, exceededMsg := EffectiveDomainCapForAccount(member)
	if domainCount+pendingCount >= cap {
		return false, exceededMsg, "/account"
	}
	return true, "", ""
}

// DomainWarmClock uses the sending path's domain clock precedence.
func DomainWarmClock(d relaystore.MemberDomain, member *relaystore.Member) time.Time {
	if !d.WarmStartAt.IsZero() {
		return d.WarmStartAt
	}
	if !d.CreatedAt.IsZero() {
		return d.CreatedAt
	}
	if member != nil {
		return member.CreatedAt
	}
	return time.Time{}
}

type DomainWarming struct {
	// Tier is warming or ramping; warmed domains omit DomainWarming.
	Tier      string `json:"tier"`
	Hourly    int    `json:"hourly"`
	Daily     int    `json:"daily"`
	Day       int    `json:"day"`
	TotalDays int    `json:"totalDays"`
	// WarmedAt is the YYYY-MM-DD date the domain reaches full speed.
	WarmedAt string `json:"warmedAt"`
}

// DomainWarmingState returns the console readout of Relay warming policy.
func DomainWarmingState(cfg relay.WarmingConfig, override string, clock time.Time, hourly, daily int, now time.Time) *DomainWarming {
	tier := relay.MemberTierWithOverride(cfg, override, clock, now)
	if tier == relay.TierWarmed {
		return nil
	}
	h, dly := relay.WarmingLimitsWithOverride(cfg, override, clock, now, hourly, daily)
	return &DomainWarming{
		Tier:      tier,
		Hourly:    h,
		Daily:     dly,
		Day:       relay.WarmingDay(cfg, clock, now),
		TotalDays: int(cfg.RampingPeriod / (24 * time.Hour)),
		WarmedAt:  clock.Add(cfg.RampingPeriod).Format("2006-01-02"),
	}
}

type buildersConsolePolicy struct {
	Safety              *MemberSafetyStatus
	LabelsKnown         bool
	HasOperatorLabel    bool
	HasRelayLabel       bool
	HasCleanSenderLabel bool
	CanAddDomain        struct {
		Allowed        bool
		Reason, Target string
	}
	DomainWarming       map[string]*DomainWarming
	RampingAt, WarmedAt string
}

func (a *API) serveConsolePolicy(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	member, err := a.store.GetMember(r.Context(), did)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	domains, err := a.store.ListMemberDomains(r.Context(), did)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	pending, err := a.store.ListActivePendingEnrollmentsByDID(r.Context(), did)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	response := buildersConsolePolicy{DomainWarming: make(map[string]*DomainWarming, len(domains))}
	response.CanAddDomain.Allowed, response.CanAddDomain.Reason, response.CanAddDomain.Target = CanAddDomain(member, len(domains), len(pending))
	if member != nil {
		response.Safety = a.MemberSendingSafety(r.Context(), did)
		cfg := relay.DefaultWarmingConfig()
		now := time.Now().UTC()
		response.RampingAt = member.CreatedAt.Add(cfg.WarmingPeriod).Format("2006-01-02")
		response.WarmedAt = member.CreatedAt.Add(cfg.RampingPeriod).Format("2006-01-02")
		for _, domain := range domains {
			response.DomainWarming[domain.Domain] = DomainWarmingState(cfg, member.WarmingOverride, DomainWarmClock(domain, member), member.HourlyLimit, member.DailyLimit, now)
		}
	}
	if len(domains) > 0 {
		labels := a.consoleLabels(r.Context(), did, "account console policy")
		response.LabelsKnown = labels.Known
		response.HasOperatorLabel = labels.HasOperator
		response.HasRelayLabel = labels.HasRelay
		response.HasCleanSenderLabel = labels.HasCleanSender
	}

	writeJSON(w, http.StatusOK, response)
}
