// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	InboundModeExternal   = "external"
	InboundModeNone       = "none"
	InboundModeForwardAll = "forward_all"

	InboundTransitionActive      = "active"
	InboundTransitionAwaitingDNS = "awaiting_dns"
	InboundTransitionPropagating = "propagating"
	InboundTransitionBlocked     = "blocked"
)

var (
	ErrDomainInboundStateNotFound = errors.New("relaystore: domain inbound state not found")
	ErrDomainInboundVersion       = errors.New("relaystore: domain inbound state version conflict")
	ErrDomainInboundNotOwned      = errors.New("relaystore: domain inbound state not owned")
	ErrDomainInboundInvalid       = errors.New("relaystore: invalid domain inbound state")
)

// DomainInboundState is comail's durable operator intent plus the mode the
// SMTP path currently executes. Desired and effective intentionally diverge
// while DNS is moving away from comail.
type DomainInboundState struct {
	Domain                string
	DesiredMode           string
	EffectiveMode         string
	TransitionStatus      string
	DNSMatchAt            time.Time
	TransitionRequestedAt time.Time
	Version               int64
	UpdatedAt             time.Time
}

func scanDomainInboundState(sc scanner) (DomainInboundState, error) {
	var state DomainInboundState
	var dnsMatchAt, requestedAt, updatedAt string
	if err := sc.Scan(&state.Domain, &state.DesiredMode, &state.EffectiveMode,
		&state.TransitionStatus, &dnsMatchAt, &requestedAt, &state.Version, &updatedAt); err != nil {
		return DomainInboundState{}, err
	}
	state.DNSMatchAt = parseTime(dnsMatchAt)
	state.TransitionRequestedAt = parseTime(requestedAt)
	state.UpdatedAt = parseTime(updatedAt)
	return state, nil
}

// GetDomainInboundState returns the persisted state for one domain.
func (s *Store) GetDomainInboundState(ctx context.Context, domain string) (DomainInboundState, error) {
	state, err := scanDomainInboundState(s.accountsDB.QueryRowContext(ctx, `
		SELECT domain, desired_mode, effective_mode, transition_status,
		       dns_match_at, transition_requested_at, version, updated_at
		FROM domain_inbound_modes WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain))))
	if errors.Is(err, sql.ErrNoRows) {
		return DomainInboundState{}, ErrDomainInboundStateNotFound
	}
	return state, err
}

// GetDomainInboundStateForOwner adds the owner boundary required by the
// member-facing control plane. Missing and cross-owner domains intentionally
// collapse to the same sentinel.
func (s *Store) GetDomainInboundStateForOwner(ctx context.Context, domain, ownerDID string) (DomainInboundState, error) {
	var storedDID string
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT did FROM member_domains WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain))).Scan(&storedDID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return DomainInboundState{}, ErrDomainInboundStateNotFound
		}
		return DomainInboundState{}, err
	}
	if !strings.EqualFold(storedDID, ownerDID) {
		return DomainInboundState{}, ErrDomainInboundNotOwned
	}
	return s.GetDomainInboundState(ctx, domain)
}

// GetDomainInboundRouting is the hot-path view used by inbound SMTP. The
// forward target is returned only for modes that intentionally preserve the
// legacy catch-all behavior.
func (s *Store) GetDomainInboundRouting(ctx context.Context, domain string) (mode, forwardTo string, found bool, err error) {
	var encrypted string
	fence := " AND d.deletion_operation_id='' AND NOT EXISTS (SELECT 1 FROM members m WHERE m.did=d.did AND " + memberDeletionCondition + ")"
	err = s.accountsDB.QueryRowContext(ctx, `
		SELECT m.effective_mode, d.forward_to
		FROM member_domains AS d
		JOIN domain_inbound_modes AS m ON m.domain = d.domain
		WHERE d.domain = ?`+fence, strings.ToLower(strings.TrimSpace(domain))).Scan(&mode, &encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if mode == InboundModeForwardAll {
		forwardTo, err = s.decryptPrivateText(encrypted, "member_domains", "forward_to", strings.ToLower(strings.TrimSpace(domain)))
		if err != nil {
			return "", "", false, err
		}
	}
	return mode, forwardTo, true, nil
}
