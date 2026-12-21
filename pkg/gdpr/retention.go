// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gdpr provides DID-scoped anonymization, retention windows, and
// account-deletion URLs. Stable hashes preserve reputation history for checks
// after re-enrollment. Anonymization uses GDPR_ANON_SALT.

package gdpr

import "time"

// Retention policy windows use fixed durations. Keep the public retention page
// aligned with these values; the constants do not themselves schedule purging.
const (
	// DeletionCooldown gives the member 14 days to cancel before cleanup.
	DeletionCooldown = 14 * 24 * time.Hour

	// ReminderLead is the seven-day reminder window before cooldown ends.
	ReminderLead = 7 * 24 * time.Hour

	// AuditLogRetention is the 360-day lookback for audit export and sign-in
	// anonymization. It does not arrange physical sign-in purging.
	AuditLogRetention = 12 * 30 * 24 * time.Hour

	// BounceHistoryRetention declares a 720-day feedback-history window.
	BounceHistoryRetention = 24 * 30 * 24 * time.Hour

	// MessageMetadataRetention declares a 90-day message-metadata ceiling.
	// Message purging is handled separately.
	MessageMetadataRetention = 90 * 24 * time.Hour
)
