// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
)

const (
	DefaultMemberDomainCap     = 1
	FounderMemberDomainCap     = 3
	MaxMemberDomainCap         = 1000
	ReviewActionDomainCapSet   = "domain_cap_set"
	ReviewActionDomainCapReset = "domain_cap_reset"
)

var ErrInvalidMemberDomainCap = errors.New("relaystore: invalid member domain limit")

func DefaultDomainCap(founding bool) int {
	if founding {
		return FounderMemberDomainCap
	}
	return DefaultMemberDomainCap
}

// DomainCap applies an explicit operator limit before the member's default.
func (m *Member) DomainCap() int {
	if m == nil {
		return DefaultMemberDomainCap
	}
	if m.DomainCapOverride != nil {
		return *m.DomainCapOverride
	}
	return DefaultDomainCap(m.FoundingMember)
}
