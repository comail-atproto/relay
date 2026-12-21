// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type operatorSessionKey struct{}
type operatorSession struct{ ticket, userAgent string }
type verifiedActorKey struct{}

// WithOperatorSession forwards the original signed browser ticket to the
// authority. The receiving authority verifies it independently and reloads the
// role. An unsigned identity or a service credential alone cannot grant access.
func WithOperatorSession(ctx context.Context, ticket, userAgent string) context.Context {
	return context.WithValue(ctx, operatorSessionKey{}, operatorSession{ticket, userAgent})
}

type OperatorRoleStore interface {
	OperatorRole(context.Context, string) (string, error)
}

// RequireOperatorSessions enforces a current operator role for every operation
// except Capabilities, which requires the service credential.
func (s *Server) RequireOperatorSessions(verifier *sessions.Verifier, roles OperatorRoleStore) error {
	if s.scope != "operator" || verifier == nil || roles == nil {
		return ErrInvalid
	}
	s.authorize = func(r *http.Request, operation string) (context.Context, error) {
		if operation == "Capabilities" {
			return r.Context(), nil
		}
		ticket := r.Header.Get("X-Comail-Operator-Ticket")
		if len(ticket) == 0 || len(ticket) > 16384 {
			return nil, ErrUnauthorized
		}
		verified, err := verifier.Verify(ticket, r.Header.Get("X-Comail-Operator-User-Agent"), sessions.FlowOperator)
		if err != nil {
			return nil, ErrUnauthorized
		}
		stored, err := roles.OperatorRole(r.Context(), verified.DID)
		if err != nil {
			return nil, ErrUnauthorized
		}
		role, valid := operator.ParseRole(stored)
		if !valid || !role.Can(s.permissions[operation]) {
			return nil, ErrForbidden
		}
		return context.WithValue(r.Context(), verifiedActorKey{}, verified.DID), nil
	}
	return nil
}

func verifiedActor(ctx context.Context) (string, bool) {
	actor, ok := ctx.Value(verifiedActorKey{}).(string)
	return actor, ok
}

// Mutations require admin unless explicitly classified as reversible
// moderation. These are the same role boundaries used by the operator UI.
func operatorStorePermission(name string, readOnly bool) operator.Action {
	if readOnly {
		return operator.ActionView
	}
	switch name {
	case "UnpauseSendingDomain", "ReviewOspreyLabel", "UnblockSentinel", "AckSentinelAlert", "ReviewSentinelAlert", "AdminAddSuppression", "AdminRemoveSuppression", "ClearBounce",
		"ClearDomainWarmingOverride", "ClearMemberWarmingOverride",
		"DeleteWarmupSeed", "InsertWarmupSeed", "UpdateWarmupSeedActive",
		"GrantProviderDeliveryProbe", "OpenProviderDeliveryHold",
		"InsertMemberReviewNote", "RecordOperatorAction",
		"SetDomainWarmingOverride", "SetMemberWarmingOverride",
		"FireMemberWelcome", "NotifyStateChange", "SendWarmup", "SendWarmupForDomain", "SendOperatorBatch",
		"SetWarmupPaused", "FireTestPage":
		return operator.ActionModerate
	default:
		return operator.ActionDestructive
	}
}
