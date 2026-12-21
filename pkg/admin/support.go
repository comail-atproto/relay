// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

var supportTierPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

// ErrSupportTierNotConfigured marks a stale tier choice: the tier was
// removed between listing and assignment, so the caller should reload.
var ErrSupportTierNotConfigured = errors.New("support tier is not configured")

// SetSupportPolicies installs a complete configuration. Community support has no
// response promise; neither a billing plan nor sender approval selects a tier.
func (a *API) SetSupportPolicies(policies []relaystore.SupportPolicy) error {
	next := map[string]relaystore.SupportPolicy{"community": {Tier: "community", URL: "mailto:postmaster@atmos.email"}}
	for _, p := range policies {
		if !supportTierPattern.MatchString(p.Tier) || p.ResponseTargetMinutes < 0 {
			return fmt.Errorf("invalid support policy")
		}
		if _, exists := next[p.Tier]; exists && p.Tier != "community" {
			return fmt.Errorf("duplicate support tier")
		}
		if p.URL != "" {
			u, err := url.Parse(p.URL)
			if err != nil || u.User != nil || !(u.Scheme == "https" && u.Host != "" || u.Scheme == "mailto" && u.Opaque != "") {
				return fmt.Errorf("invalid support URL")
			}
		}
		next[p.Tier] = p
	}
	a.supportMu.Lock()
	a.supportPolicies = next
	a.supportMu.Unlock()
	return nil
}

func (a *API) SupportPolicies() []relaystore.SupportPolicy {
	a.supportMu.RLock()
	defer a.supportMu.RUnlock()
	if a.supportPolicies == nil {
		return []relaystore.SupportPolicy{{Tier: "community", URL: "mailto:postmaster@atmos.email"}}
	}
	out := make([]relaystore.SupportPolicy, 0, len(a.supportPolicies))
	for _, p := range a.supportPolicies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tier < out[j].Tier })
	return out
}

func (a *API) MemberSupport(ctx context.Context, did string) relaystore.MemberSupport {
	tier := "community"
	if a.store != nil {
		if saved, err := a.store.GetSupportTier(ctx, did); err == nil {
			tier = saved
		}
	}
	policies := a.SupportPolicies()
	// Removed policies never retain a stale response target.
	var community relaystore.SupportPolicy
	for _, p := range policies {
		if p.Tier == tier {
			return relaystore.MemberSupport{Tier: p.Tier, URL: p.URL, ResponseTargetMinutes: p.ResponseTargetMinutes}
		}
		if p.Tier == "community" {
			community = p
		}
	}
	return relaystore.MemberSupport{Tier: community.Tier, URL: community.URL, ResponseTargetMinutes: community.ResponseTargetMinutes}
}

func (a *API) AssignSupportTier(ctx context.Context, did, tier, actor, reason string) error {
	for _, p := range a.SupportPolicies() {
		if p.Tier == tier {
			return a.store.AssignSupportTier(ctx, did, tier, actor, reason)
		}
	}
	return ErrSupportTierNotConfigured
}
