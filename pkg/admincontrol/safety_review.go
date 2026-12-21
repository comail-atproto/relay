// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func (r *Runtime) GetOspreyReview(ctx context.Context, did string) (relay.OspreyReviewSnapshot, error) {
	if r.options.Osprey == nil {
		return relay.OspreyReviewSnapshot{}, appcontrol.ErrUnavailable
	}
	return r.options.Osprey.GetReviewSnapshot(ctx, did, len(r.options.OspreyReviewToken) >= 32)
}

func (r *Runtime) ReviewOspreyLabel(ctx context.Context, did, label, revision, reason, actor string) (bool, error) {
	if strings.TrimSpace(reason) == "" || strings.TrimSpace(actor) == "" || revision == "" ||
		(label != "auto_suspended" && label != "domain_spray_suspended" && label != "burst_warming") {
		return false, appcontrol.ErrInvalid
	}
	if r.options.Store == nil || r.options.Osprey == nil || len(r.options.OspreyReviewToken) < 32 {
		return false, appcontrol.ErrUnavailable
	}
	result, err := r.options.Osprey.ReviewLabel(ctx, did, label, revision, actor, reason, r.options.OspreyReviewToken)
	changed := result.Changed
	// PostgreSQL holds the transactional prior-evidence receipt. On an
	// idempotent replay the receipt names the original reviewer; audit that
	// review, not the retry caller's actor or reason.
	if err == nil || changed || result.Actor != "" {
		auditActor := actor
		detail := fmt.Sprintf("label=%s revision=%s changed=%t: %s", label, revision, changed, reason)
		if result.Actor != "" {
			auditActor = result.Actor
			detail = fmt.Sprintf("label=%s revision=%s changed=%t actor=%s reviewedAt=%s priorLabel=%s: %s", label, revision, changed, result.Actor, result.ReviewedAt, string(result.PriorLabel), result.Reason)
		}
		if auditErr := r.options.Store.RecordOperatorAction(ctx, auditActor, "atproto", "osprey.review", did, detail); auditErr != nil {
			return changed, auditErr
		}
	}
	if errors.Is(err, relay.ErrOspreyReviewConflict) {
		return false, appcontrol.ErrConflict
	}
	return changed, err
}

func (r *Runtime) ListSupportPolicies(ctx context.Context) ([]relaystore.SupportPolicy, error) {
	if r.options.API == nil {
		return nil, appcontrol.ErrUnavailable
	}
	return r.options.API.SupportPolicies(), nil
}
func (r *Runtime) GetSenderSupport(ctx context.Context, did string) (relaystore.MemberSupport, error) {
	if r.options.API == nil {
		return relaystore.MemberSupport{}, appcontrol.ErrUnavailable
	}
	return r.options.API.MemberSupport(ctx, did), nil
}
func (r *Runtime) AssignSupportTier(ctx context.Context, did, tier, reason, actor string) error {
	if r.options.API == nil {
		return appcontrol.ErrUnavailable
	}
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || len(reason) > 2000 {
		return appcontrol.ErrInvalid
	}
	err := r.options.API.AssignSupportTier(ctx, did, tier, actor, reason)
	switch {
	case errors.Is(err, admin.ErrSupportTierNotConfigured):
		return appcontrol.ErrInvalid
	case errors.Is(err, relaystore.ErrAccountDeleting):
		return appcontrol.ErrConflict
	case errors.Is(err, sql.ErrNoRows):
		return appcontrol.ErrNotFound
	}
	return err
}
