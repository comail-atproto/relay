// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"database/sql"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// StoreErrors names stable domain conflicts without exposing database or provider details.
func StoreErrors() map[string]error {
	return map[string]error{
		"not-found":                         sql.ErrNoRows,
		"ErrAPIKeyNotFound":                 relaystore.ErrAPIKeyNotFound,
		"ErrAliasExists":                    relaystore.ErrAliasExists,
		"ErrAliasNotFound":                  relaystore.ErrAliasNotFound,
		"ErrAppGrantNotFound":               relaystore.ErrAppGrantNotFound,
		"ErrDMARCReportExists":              relaystore.ErrDMARCReportExists,
		"ErrDeletionAlreadyRequested":       relaystore.ErrDeletionAlreadyRequested,
		"ErrDeletionCooldownPassed":         relaystore.ErrDeletionCooldownPassed,
		"ErrDomainAuthTestWarmupLedger":     relaystore.ErrDomainAuthTestWarmupLedger,
		"ErrDomainInboundInvalid":           relaystore.ErrDomainInboundInvalid,
		"ErrDomainInboundNotOwned":          relaystore.ErrDomainInboundNotOwned,
		"ErrDomainInboundStateNotFound":     relaystore.ErrDomainInboundStateNotFound,
		"ErrDomainInboundVersion":           relaystore.ErrDomainInboundVersion,
		"ErrDomainLimitTargetNotFound":      relaystore.ErrDomainLimitTargetNotFound,
		"ErrDomainNotFound":                 relaystore.ErrDomainNotFound,
		"ErrDomainAliasesActive":            relaystore.ErrDomainAliasesActive,
		"ErrDomainInboxActive":              relaystore.ErrDomainInboxActive,
		"ErrEmailAlreadyVerified":           relaystore.ErrEmailAlreadyVerified,
		"ErrEmailVerifyExpired":             relaystore.ErrEmailVerifyExpired,
		"ErrEmailVerifyTokenMismatch":       relaystore.ErrEmailVerifyTokenMismatch,
		"ErrInboundWebhookEndpointNotFound": relaystore.ErrInboundWebhookEndpointNotFound,
		"ErrInboundWebhookPayloadTooLarge":  relaystore.ErrInboundWebhookPayloadTooLarge,
		"ErrInvalidAliasLocalpart":          relaystore.ErrInvalidAliasLocalpart,
		"ErrInvalidAliasTargets":            relaystore.ErrInvalidAliasTargets,
		"ErrInvalidInboundPayloadMode":      relaystore.ErrInvalidInboundPayloadMode,
		"ErrInvalidMemberDomainCap":         relaystore.ErrInvalidMemberDomainCap,
		"ErrMemberNotFound":                 relaystore.ErrMemberNotFound,
		"ErrMemberStateNotification":        relaystore.ErrMemberStateNotification,
		"ErrMessageNotFound":                relaystore.ErrMessageNotFound,
		"ErrNoDeletionRequest":              relaystore.ErrNoDeletionRequest,
		"ErrOperatorWarmupDomainNotOwned":   relaystore.ErrOperatorWarmupDomainNotOwned,
		"ErrRouteExists":                    relaystore.ErrRouteExists,
		"ErrRouteNotFound":                  relaystore.ErrRouteNotFound,
		"ErrSchemaTooNew":                   relaystore.ErrSchemaTooNew,
		"ErrSentinelAlertNotFound":          relaystore.ErrSentinelAlertNotFound,
		"ErrSentinelOverrideNotFound":       relaystore.ErrSentinelOverrideNotFound,
		"ErrSentinelProfileNotFound":        relaystore.ErrSentinelProfileNotFound,
		"ErrSignupBlockedByStatus":          relaystore.ErrSignupBlockedByStatus,
		"ErrTooManyInboundWebhookEndpoints": relaystore.ErrTooManyInboundWebhookEndpoints,
		"ErrTooManyWebhookEndpoints":        relaystore.ErrTooManyWebhookEndpoints,
		"ErrWebhookDeliveryNotFound":        relaystore.ErrWebhookDeliveryNotFound,
		"ErrWebhookEndpointNotFound":        relaystore.ErrWebhookEndpointNotFound,
	}
}
