// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrMemberStateNotification identifies a lifecycle mutation that was rolled
// back because its durable webhook outbox projection could not be written.
var ErrMemberStateNotification = errors.New("relaystore: member state notification failed")

// MemberStatusTransition describes an authoritative account-status change.
// Notification delivery is deliberately injected through an interface so the
// store does not depend on the webhook package (which already depends on the
// store for its durable outbox).
type MemberStatusTransition struct {
	AccountEffectID int64
	MemberDID       string
	PreviousStatus  string
	CurrentStatus   string
	Reason          string
}

// DomainPauseTransition describes a registered domain crossing the paused
// boundary. Reason is the new reason on pause and the last recorded reason on
// unpause, so recovery notifications retain the incident context.
type DomainPauseTransition struct {
	MemberDID string
	Domain    string
	Paused    bool
	Reason    string
}

// MemberStateNotifier projects lifecycle transitions into the durable webhook
// outbox in the same transaction as the state mutation. An error aborts both
// writes, preventing a load-bearing safety state from changing silently.
type MemberStateNotifier interface {
	NotifyMemberStatusTransition(ctx context.Context, tx *sql.Tx, transition MemberStatusTransition) error
	NotifyDomainPauseTransition(ctx context.Context, tx *sql.Tx, transition DomainPauseTransition) error
}

// DomainVerifiedTransition describes a member domain crossing into the
// verified state (its member_domains row being created by
// EnrollVerifiedMember). EventID is the id of the relay_events row the pull
// API serves for the same crossing, so push and pull name one event.
type DomainVerifiedTransition struct {
	MemberDID  string
	Domain     string
	EventID    int64
	VerifiedAt time.Time
}

// DomainVerificationNotifier is an optional extension of MemberStateNotifier.
// It is a separate interface so existing MemberStateNotifier implementations
// keep compiling; EnrollVerifiedMember projects the push side only when the
// configured notifier implements it.
type DomainVerificationNotifier interface {
	NotifyDomainVerified(ctx context.Context, tx *sql.Tx, transition DomainVerifiedTransition) error
}

// SetMemberStateNotifier wires the durable member-webhook outbox. Production
// sets this once during startup before any worker starts; nil disables it.
func (s *Store) SetMemberStateNotifier(notifier MemberStateNotifier) {
	s.memberStateNotifier = notifier
}
