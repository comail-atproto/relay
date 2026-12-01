// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// BounceProcessor tracks bounce rates per member and triggers auto-suspension.
type BounceProcessor struct {
	store *relaystore.Store

	// Thresholds (configurable)
	warningBounceRate float64 // e.g. 0.05 (5%)
	suspendBounceRate float64 // e.g. 0.10 (10%)
	minSendsForBounce int64   // minimum sends before bounce rate is evaluated
	bounceWindowHours int     // hours to look back for bounce rate calculation

	// sentinelEnforcementActive flips the auto-suspend branch into a
	// no-op log so Sentinel's bounce_surge rule (red at 15%) can own
	// the action without competing with this legacy 10% path
	// (chainlink #727). When false (default), behaviour matches the
	// pre-#727 main exactly — the feature is opt-in from main.go.
	sentinelEnforcementActive bool
}

// BounceConfig holds bounce processing configuration.
type BounceConfig struct {
	WarningBounceRate float64 // fraction, e.g. 0.05 for 5%
	SuspendBounceRate float64 // fraction, e.g. 0.10 for 10%
	MinSendsForBounce int64   // min sends before enforcement kicks in
	BounceWindowHours int     // lookback window in hours
}

// DefaultBounceConfig returns sensible defaults.
func DefaultBounceConfig() BounceConfig {
	return BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	}
}

// NewBounceProcessor creates a bounce processor with the given config.
func NewBounceProcessor(store *relaystore.Store, cfg BounceConfig) *BounceProcessor {
	return &BounceProcessor{
		store:             store,
		warningBounceRate: cfg.WarningBounceRate,
		suspendBounceRate: cfg.SuspendBounceRate,
		minSendsForBounce: cfg.MinSendsForBounce,
		bounceWindowHours: cfg.BounceWindowHours,
	}
}

// WithSentinelEnforcement opts the processor into the Phase 3
// (chainlink #727) migration: when Sentinel is enforcing red-tier
// suspends, the legacy 10%-bounce auto-suspend path here must defer
// to Sentinel's bounce_surge rule (red at 15%) so the relay never
// double-suspends or races between two competing actions. Feedback
// event recording + warning logs are untouched — only the
// local hold is skipped. Returns the receiver for
// fluent construction at the wiring site.
func (bp *BounceProcessor) WithSentinelEnforcement(active bool) *BounceProcessor {
	bp.sentinelEnforcementActive = active
	return bp
}

// BounceStats holds bounce rate data for a member.
type BounceStats struct {
	MemberDID    string
	TotalSent    int64
	TotalBounced int64
	BounceRate   float64
}

// RecordBounce records a bounce feedback event and evaluates the member's bounce rate.
// Returns the action taken: "none", "warning", or "suspended".
func (bp *BounceProcessor) RecordBounce(ctx context.Context, memberDID, recipient, details string) (string, error) {
	return bp.RecordBounceForMessage(ctx, memberDID, "", recipient, details)
}

// RecordBounceForMessage is RecordBounce with an optional Message-ID used to
// correlate direct-delivery feedback with the messages row in operator/member
// bounce views. Inbound DSNs may not carry a trustworthy original Message-ID,
// so RecordBounce keeps the empty-ID compatibility path.
func (bp *BounceProcessor) RecordBounceForMessage(ctx context.Context, memberDID, messageID, recipient, details string) (string, error) {
	// Defense-in-depth (chainlink #1472): scrub any email-address-shaped
	// tokens out of the details string before it is persisted to
	// feedback_events.details. The outbound path scrubs at Queue.deliver
	// already, but RecordBounce is also called from the inbound bounce
	// handler (where details is a raw DSN diagnostic that may echo the
	// recipient). Scrubbing here guarantees no raw address reaches the
	// store regardless of the caller.
	details = loghash.ScrubAddresses(details)
	// Record the individual bounce event for audit trail
	if _, err := bp.store.InsertFeedbackEvent(ctx, &relaystore.FeedbackEvent{
		MemberDID: memberDID,
		EventType: "bounce_hard",
		MessageID: messageID,
		Recipient: recipient,
		Details:   details,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		log.Printf("bounce.feedback_insert_error: did=%s error=%v", memberDID, err)
	}

	// Get bounce stats for this member
	stats, err := bp.GetBounceStats(ctx, memberDID)
	if err != nil {
		return "", fmt.Errorf("get bounce stats: %w", err)
	}

	// Not enough sends to evaluate
	if stats.TotalSent < bp.minSendsForBounce {
		log.Printf("bounce.recorded: did=%s total_sent=%d total_bounced=%d rate=%.4f action=none (below_minimum)",
			memberDID, stats.TotalSent, stats.TotalBounced, stats.BounceRate)
		return "none", nil
	}

	// Check thresholds
	if stats.BounceRate >= bp.suspendBounceRate {
		// Phase 3 migration (chainlink #727): when Sentinel is the
		// enforcer of record, defer to its bounce_surge rule and
		// skip the local hold. The feedback event has
		// already been recorded above so audit data is intact.
		if bp.sentinelEnforcementActive {
			log.Printf("bounce.auto_suspend.skipped: did=%s rate=%.4f reason=sentinel_enforcement_active",
				memberDID, stats.BounceRate)
			return "sentinel-defer", nil
		}

		reason := fmt.Sprintf("bounce rate %.1f%% exceeds %.1f%% threshold (window: %dh, sent: %d, bounced: %d)",
			stats.BounceRate*100, bp.suspendBounceRate*100, bp.bounceWindowHours, stats.TotalSent, stats.TotalBounced)

		if err := bp.store.SetMemberMailHold(ctx, memberDID, relaystore.MailHoldBounce, reason); err != nil {
			return "", fmt.Errorf("suspend member: %w", err)
		}

		log.Printf("bounce.auto_suspend: did=%s rate=%.4f threshold=%.4f reason=%q",
			memberDID, stats.BounceRate, bp.suspendBounceRate, reason)
		return "suspended", nil
	}

	if stats.BounceRate >= bp.warningBounceRate {
		log.Printf("bounce.warning: did=%s rate=%.4f threshold=%.4f sent=%d bounced=%d",
			memberDID, stats.BounceRate, bp.warningBounceRate, stats.TotalSent, stats.TotalBounced)
		return "warning", nil
	}

	log.Printf("bounce.recorded: did=%s rate=%.4f sent=%d bounced=%d action=none",
		memberDID, stats.BounceRate, stats.TotalSent, stats.TotalBounced)
	return "none", nil
}

// RecordAddressFailure writes a source='bounce' suppression row for a hard
// bounce that says the recipient address itself is gone (#542), and
// reports whether a new row was written. status is the DSN Status field
// and diag the Diagnostic-Code, or the enhanced status and raw response on
// direct delivery; RecipientAddressFailure decides. Anything else — a
// policy block, a full mailbox, the non-DSN "hard" fallback, a missing
// recipient — is a no-op here. Those bounces still feed the member's rate
// through RecordBounceForMessage; they just don't touch pool-wide consent
// state, because a suppression row holds for every category and an
// operator removal is the only way back.
func (bp *BounceProcessor) RecordAddressFailure(ctx context.Context, memberDID, recipient, status, diag string) (bool, error) {
	if strings.TrimSpace(recipient) == "" || !RecipientAddressFailure(status, diag) {
		return false, nil
	}
	added, err := bp.store.InsertBounceSuppression(ctx, memberDID, recipient)
	if err != nil {
		return false, fmt.Errorf("record address failure: %w", err)
	}
	return added, nil
}

// RecordSoftBounceForMessage persists an exhausted transient delivery failure
// without feeding hard-bounce reputation or suspension logic. A message can
// be terminal after the queue exhausts retries while still being soft (SMTP
// 4xx, DNS/transport failure, TLS handshake failure). Treating those as hard
// poisoned member/domain/Sentinel rates; #2194 keeps them auditable instead.
func (bp *BounceProcessor) RecordSoftBounceForMessage(ctx context.Context, memberDID, messageID, recipient, details string) error {
	details = loghash.ScrubAddresses(details)
	if _, err := bp.store.InsertFeedbackEvent(ctx, &relaystore.FeedbackEvent{
		MemberDID: memberDID,
		EventType: "bounce_soft",
		MessageID: messageID,
		Recipient: recipient,
		Details:   details,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("insert soft-bounce feedback: %w", err)
	}
	log.Printf("bounce.soft_recorded: did=%s", loghash.ForLog(memberDID))
	return nil
}

// RecordSoftBounce is the inbound-DSN compatibility form when no trustworthy
// original Message-ID is available.
func (bp *BounceProcessor) RecordSoftBounce(ctx context.Context, memberDID, recipient, details string) error {
	return bp.RecordSoftBounceForMessage(ctx, memberDID, "", recipient, details)
}

// GetBounceStats returns bounce statistics for a member within the configured window.
func (bp *BounceProcessor) GetBounceStats(ctx context.Context, memberDID string) (*BounceStats, error) {
	since := time.Now().UTC().Add(-time.Duration(bp.bounceWindowHours) * time.Hour)
	sent, bounced, err := bp.store.GetMessageCounts(ctx, memberDID, since)
	if err != nil {
		return nil, err
	}

	var rate float64
	if sent > 0 {
		rate = float64(bounced) / float64(sent)
	}

	return &BounceStats{
		MemberDID:    memberDID,
		TotalSent:    sent,
		TotalBounced: bounced,
		BounceRate:   rate,
	}, nil
}

// ParseVERPBounce extracts the member DID hash and recipient hash from a VERP address.
// Returns (memberHash, recipientHash, ok).
// Format: bounces+<memberHash>+<recipientHash>@<domain>
func ParseVERPBounce(returnPath string) (string, string, bool) {
	// Strip angle brackets if present
	returnPath = strings.TrimPrefix(returnPath, "<")
	returnPath = strings.TrimSuffix(returnPath, ">")

	parts := strings.SplitN(returnPath, "@", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	local := parts[0]

	if !strings.HasPrefix(local, "bounces+") {
		return "", "", false
	}

	local = strings.TrimPrefix(local, "bounces+")
	hashParts := strings.SplitN(local, "+", 2)
	if len(hashParts) != 2 || hashParts[0] == "" || hashParts[1] == "" {
		return "", "", false
	}

	return hashParts[0], hashParts[1], true
}
