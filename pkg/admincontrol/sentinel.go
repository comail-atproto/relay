// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

func (r *Runtime) GetSentinelEnabled(context.Context) (bool, error) {
	return r.options.Sentinel.Enabled(), nil
}

func (r *Runtime) ReviewSentinelAlert(ctx context.Context, did string, alertID int64, reason, actor string) (relaystore.SentinelReviewResult, error) {
	if alertID <= 0 || len(reason) > 2000 || strings.TrimSpace(reason) == "" || strings.TrimSpace(actor) == "" {
		return relaystore.SentinelReviewResult{}, appcontrol.ErrInvalid
	}
	if r.options.Store == nil {
		return relaystore.SentinelReviewResult{}, appcontrol.ErrUnavailable
	}
	return r.options.Store.ReviewSentinelFalsePositive(ctx, did, alertID, actor, reason, time.Now().UTC())
}

func (r *Runtime) SetSentinelOverride(ctx context.Context, override *relaystore.SentinelOverride, reason, actor string, now time.Time) (int64, error) {
	if override == nil || strings.TrimSpace(reason) == "" || actor == "" {
		return 0, appcontrol.ErrInvalid
	}
	copy := *override
	switch copy.OverrideType {
	case relaystore.SentinelOverrideAllowlist:
		copy.ThresholdMult = 1
	case relaystore.SentinelOverrideThresholdMult:
		if copy.ThresholdMult <= 0 {
			return 0, appcontrol.ErrInvalid
		}
	default:
		return 0, appcontrol.ErrInvalid
	}
	id, err := r.options.Store.InsertSentinelOverride(ctx, &copy, reason, actor, now)
	if err == nil && r.options.Sentinel != nil {
		if err := sentinel.RefreshOverridesGauge(ctx, r.options.Sentinel.Metrics(), r.options.Store, now); err != nil {
			log.Print("sentinel override gauge refresh failed")
		}
	}
	return id, err
}

func (r *Runtime) EscalateSentinel(ctx context.Context, did, tier, reason, actor string) (appcontrol.SentinelEscalation, error) {
	result := appcontrol.SentinelEscalation{}
	switch tier {
	case sentinel.TierGreen, sentinel.TierYellow, sentinel.TierOrange, sentinel.TierRed:
	default:
		return result, appcontrol.ErrInvalid
	}
	if strings.TrimSpace(reason) == "" || actor == "" {
		return result, appcontrol.ErrInvalid
	}
	store := r.options.Store
	now := time.Now().UTC()
	profile, err := store.GetSentinelProfile(ctx, did)
	if errors.Is(err, relaystore.ErrSentinelProfileNotFound) {
		if err := store.RecordSentinelSubmission(ctx, did, 0, "", now); err != nil {
			return result, err
		}
		profile, err = store.GetSentinelProfile(ctx, did)
	}
	if err != nil {
		return result, err
	}
	prior := sentinel.TierGreen
	if profile != nil && profile.Tier != "" {
		prior = profile.Tier
	}
	if err := store.UpdateSentinelTier(ctx, did, tier, 0, now); err != nil {
		return result, err
	}
	id, err := store.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: tier, RuleName: "manual:escalate", Summary: "Operator escalated to " + tier + ": " + reason,
		ActionTaken: "manual_escalate by " + actor, CreatedAt: now,
	})
	if err != nil {
		return result, err
	}
	return appcontrol.SentinelEscalation{DID: did, PriorTier: prior, NewTier: tier, AlertID: id, ActedAt: now, ActedBy: actor}, nil
}

func (r *Runtime) UnblockSentinel(ctx context.Context, did, actor string) (appcontrol.SentinelUnblock, error) {
	result := appcontrol.SentinelUnblock{}
	store := r.options.Store
	priorState, priorReason, err := store.ReleaseSentinelMailHold(ctx, did)
	if errors.Is(err, sql.ErrNoRows) {
		return result, appcontrol.ErrNotFound
	}
	if err != nil {
		return result, err
	}
	now := time.Now().UTC()
	result = appcontrol.SentinelUnblock{DID: did, PriorState: priorState, ActedAt: now, ActedBy: actor}
	if priorState != relaystore.StatusSuspended {
		return result, nil
	}
	if priorReason == "" {
		return result, appcontrol.ErrConflict
	}
	result.PriorReason = priorReason
	result.AuditID, err = store.InsertSentinelUnblockAudit(ctx, did, priorReason, actor, now)
	if err != nil {
		log.Print("sentinel unblock succeeded but audit insert failed")
	}
	result.Rule = strings.TrimPrefix(priorReason, sentinel.SentinelSuspendReasonPrefix)
	if result.Rule == "" {
		result.Rule = "unknown"
	}
	if r.options.Sentinel != nil {
		metrics := r.options.Sentinel.Metrics()
		if metrics != nil && metrics.FalsePositives != nil {
			metrics.FalsePositives.WithLabelValues(result.Rule).Inc()
		}
	}
	return result, nil
}
