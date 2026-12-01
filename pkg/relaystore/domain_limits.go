// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
)

var ErrDomainLimitTargetNotFound = errors.New("domain limit target not found")

// Review-note actions for explicit per-domain send ceilings.
const (
	ReviewActionDomainLimitsSet   = "domain_limits_set"
	ReviewActionDomainLimitsReset = "domain_limits_reset"
)
