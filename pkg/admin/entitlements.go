// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"github.com/comail-atproto/comail-relay/internal/senderpolicy"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Entitlements combine plan domain caps, stored account limits and founder floors.

// Founder floors preserve the durable founding entitlement without reducing higher limits.
const (
	FounderDomainCap     = relaystore.FounderMemberDomainCap
	FounderAccountHourly = senderpolicy.FounderHourlyLimit
	FounderAccountDaily  = senderpolicy.FounderDailyLimit
)

// Entitlements is a member's resolved operative limits.
type Entitlements struct {
	// DomainCap is how many sending domains the account may enroll.
	DomainCap int
	// AccountHourly and AccountDaily are per-DID ceilings. The send path
	// also applies per-domain warming limits and enforces the stricter gate.
	AccountHourly int
	AccountDaily  int
}

// ResolveEntitlements combines the free domain cap and stored account limits.
// Founding status raises each value to its floor and preserves higher send limits.
func ResolveEntitlements(founding bool, plan string, memberHourly, memberDaily int) Entitlements {
	hourly, daily := senderpolicy.AccountLimits(founding, memberHourly, memberDaily)
	e := Entitlements{
		DomainCap:     relaystore.DefaultMemberDomainCap,
		AccountHourly: hourly,
		AccountDaily:  daily,
	}
	if founding {
		e.DomainCap = max(e.DomainCap, FounderDomainCap)
	}
	return e
}

// EntitlementsFor combines stored limits and founder grants without paid plans.
func (a *API) EntitlementsFor(founding bool, plan string, memberHourly, memberDaily int) Entitlements {
	return ResolveEntitlements(founding, plan, memberHourly, memberDaily)
}
