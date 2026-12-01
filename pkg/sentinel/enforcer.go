// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Enforcement suspends members at red tier with a Sentinel-tagged reason.
// Disabling enforcement skips member changes while rule evaluation, alerts and
// tier transitions continue. Orange-tier rate-limit changes are not implemented.

import (
	"context"
	"fmt"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// EnforcerStore provides the hold write needed for enforcement.
type EnforcerStore interface {
	SetMemberMailHold(ctx context.Context, did, source, reason string) error
}

// SentinelSuspendReasonPrefix precedes the rule name in a Sentinel hold reason.
const SentinelSuspendReasonPrefix = "sentinel:red:"

// ApplyEnforcement suspends a member only when enforcement is enabled and
// newTier is red. The reason tags the triggering rule so Sentinel-aware unblock
// can attribute false positives.
// Disabled and other-tier calls return a skipped action; store errors propagate.
func ApplyEnforcement(
	ctx context.Context,
	store EnforcerStore,
	did string,
	oldTier, newTier string,
	triggeringRule string,
	enforcementEnabled bool,
) (string, error) {
	if !enforcementEnabled {
		return "skipped:disabled", nil
	}
	if newTier != TierRed {
		return "skipped:not-applicable", nil
	}
	reason := SentinelSuspendReasonPrefix + triggeringRule
	if err := store.SetMemberMailHold(ctx, did, relaystore.MailHoldSentinel, reason); err != nil {
		return "", fmt.Errorf("sentinel.enforce.red: set_mail_hold: %w", err)
	}
	return "suspended", nil
}
