// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"strconv"
	"strings"
)

type buildersRouteScope uint8

const (
	buildersScopeMember buildersRouteScope = iota
	buildersScopeDomain
	buildersScopeVerifyDomain
	buildersScopeInboundDomain
	buildersScopePendingEnrollment
)

type buildersRoute struct {
	method, pattern string
	scope           buildersRouteScope
	recovery        bool
	senderKey       bool
}

// Accounts v1 uses this allowlist for every session-authorized route. Recovery
// proofs can only read the member. Sender
// keys retain the separate webhook API.
var buildersRoutes = []buildersRoute{
	{"GET", "/admin/account/member/{did}", buildersScopeMember, true, false},
	{"GET", "/admin/account/member/{did}/domain-gate", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/console-policy", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/deletion", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/data-export", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/domains", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/api-keys", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/pending-count", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/pending-list", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/deliverability", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/dmarc", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/monthly-count", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/sent-emails-domains", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/sent-emails", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/events", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/complaints", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/bounces", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/suppressions", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/sender-reputation", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/dmarc-pass-rate", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/rate-count", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/inbound-webhooks", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/aliases", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/inbound-routes", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/app-grants", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/marque-purchases", buildersScopeMember, false, false},
	{"POST", "/admin/account/member/{did}/test-send", buildersScopeMember, false, false},
	{"POST", "/admin/account/member/{did}/inbound-webhooks", buildersScopeMember, false, false},
	{"POST", "/admin/account/member/{did}/marque-probe", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/dmarc-report/{id}", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/inbound-webhooks/{id}", buildersScopeMember, false, false},
	{"DELETE", "/admin/account/member/{did}/inbound-webhooks/{id}", buildersScopeMember, false, false},
	{"GET", "/admin/account/member/{did}/webhooks", buildersScopeMember, false, true},
	{"POST", "/admin/account/member/{did}/webhooks", buildersScopeMember, false, true},
	{"GET", "/admin/account/member/{did}/webhooks/{id}", buildersScopeMember, false, true},
	{"PATCH", "/admin/account/member/{did}/webhooks/{id}", buildersScopeMember, false, true},
	{"DELETE", "/admin/account/member/{did}/webhooks/{id}", buildersScopeMember, false, true},
	{"POST", "/admin/account/member/{did}/webhooks/{id}/rotate-secret", buildersScopeMember, false, true},
	{"GET", "/admin/account/member/{did}/webhooks/{id}/deliveries", buildersScopeMember, false, true},
	{"GET", "/admin/account/member/{did}/webhooks/deliveries/{delivery}", buildersScopeMember, false, true},
	{"POST", "/admin/account/member/{did}/webhooks/deliveries/{delivery}/replay", buildersScopeMember, false, true},
	{"GET", "/admin/bounce-reporting/{did}", buildersScopeMember, false, false},
	{"POST", "/admin/bounce-reporting/{did}", buildersScopeMember, false, false},
	{"GET", "/admin/domain/{domain}/test-results", buildersScopeDomain, false, false},
	{"GET", "/admin/account/domain/{domain}", buildersScopeDomain, false, false},
	{"GET", "/admin/account/domain/{domain}/console-state", buildersScopeDomain, false, false},
	{"GET", "/admin/account/domain/{domain}/verify-state", buildersScopeVerifyDomain, false, false},
	{"GET", "/admin/account/domain/{domain}/inbound-policy", buildersScopeDomain, false, false},
	{"GET", "/admin/account/domain/{domain}/dkim-rotation", buildersScopeDomain, false, false},
	{"POST", "/admin/account/domain/{domain}/dkim-rotation/stage", buildersScopeDomain, false, false},
	{"POST", "/admin/account/domain/{domain}/dkim-rotation/activate", buildersScopeDomain, false, false},
	{"POST", "/admin/account/domain/{domain}/dkim-rotation/rollback", buildersScopeDomain, false, false},
	{"POST", "/admin/account/domain/{domain}/dkim-rotation/retire", buildersScopeDomain, false, false},
	{"GET", "/admin/account/domains/{domain}/inbound-mode", buildersScopeInboundDomain, false, false},
	{"GET", "/admin/account/pending-enrollment/{token}", buildersScopePendingEnrollment, false, false},
}

func matchBuildersRoute(method, path string) (buildersRoute, map[string]string, bool) {
	parts := strings.Split(path, "/")
	for _, route := range buildersRoutes {
		if method != route.method {
			continue
		}
		pattern := strings.Split(route.pattern, "/")
		if len(parts) != len(pattern) {
			continue
		}
		params := make(map[string]string)
		matched := true
		for i, part := range pattern {
			if strings.HasPrefix(part, "{") {
				key := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
				if parts[i] == "" || parts[i] == "." || parts[i] == ".." {
					matched = false
					break
				}
				if key == "id" {
					id, err := strconv.ParseInt(parts[i], 10, 64)
					if err != nil || id <= 0 {
						matched = false
						break
					}
				}
				params[key] = parts[i]
			} else if part != parts[i] {
				matched = false
				break
			}
		}
		if matched {
			return route, params, true
		}
	}
	return buildersRoute{}, nil, false
}
