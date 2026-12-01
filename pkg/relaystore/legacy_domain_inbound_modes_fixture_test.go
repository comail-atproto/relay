// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type DomainInboundChange struct {
	Domain           string
	ActorDID         string
	DesiredMode      string
	EffectiveMode    string
	TransitionStatus string
	DNSMatchAt       time.Time
	ForwardTo        string
	ExpectedVersion  int64
	Reason           string
}

func validDesiredInboundMode(mode string) bool {
	switch mode {
	case InboundModeExternal, InboundModeNone, InboundModeForwardAll:
		return true
	default:
		return false
	}
}

func validEffectiveInboundMode(mode string) bool { return validDesiredInboundMode(mode) }

func validInboundTransitionStatus(status string) bool {
	switch status {
	case InboundTransitionActive, InboundTransitionAwaitingDNS, InboundTransitionPropagating, InboundTransitionBlocked:
		return true
	default:
		return false
	}
}

func insertDefaultDomainInboundStateTx(ctx context.Context, tx *sql.Tx, domain, forwardTo string, now time.Time) error {
	mode := InboundModeExternal
	if strings.TrimSpace(forwardTo) != "" {
		mode = InboundModeForwardAll
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO domain_inbound_modes
		(domain, desired_mode, effective_mode, transition_status, version, updated_at)
		VALUES (?, ?, ?, 'active', 1, ?)`, strings.ToLower(strings.TrimSpace(domain)), mode, mode, formatTime(now.UTC()))
	return err
}

func (s *Store) ApplyDomainInboundChange(ctx context.Context, change DomainInboundChange) (DomainInboundState, error) {
	change.Domain = strings.ToLower(strings.TrimSpace(change.Domain))
	change.ForwardTo = strings.TrimSpace(change.ForwardTo)
	if change.Domain == "" || change.ActorDID == "" || !validDesiredInboundMode(change.DesiredMode) ||
		!validEffectiveInboundMode(change.EffectiveMode) || !validInboundTransitionStatus(change.TransitionStatus) || change.ExpectedVersion <= 0 {
		return DomainInboundState{}, ErrDomainInboundInvalid
	}
	if change.DesiredMode == InboundModeForwardAll && change.ForwardTo == "" {
		return DomainInboundState{}, ErrDomainInboundInvalid
	}

	var encryptedForward string
	var err error
	if change.DesiredMode == InboundModeForwardAll {
		encryptedForward, err = s.encryptPrivateText(change.ForwardTo, "member_domains", "forward_to", change.Domain)
		if err != nil {
			return DomainInboundState{}, fmt.Errorf("encrypt inbound forward target: %w", err)
		}
	}

	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return DomainInboundState{}, err
	}
	defer tx.Rollback()

	var ownerDID string
	if err := tx.QueryRowContext(ctx, `SELECT did FROM member_domains WHERE domain = ?`, change.Domain).Scan(&ownerDID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return DomainInboundState{}, ErrDomainInboundStateNotFound
		}
		return DomainInboundState{}, err
	}
	if !strings.EqualFold(ownerDID, change.ActorDID) {
		return DomainInboundState{}, ErrDomainInboundNotOwned
	}

	current, err := scanDomainInboundState(tx.QueryRowContext(ctx, `
		SELECT domain, desired_mode, effective_mode, transition_status,
		       dns_match_at, transition_requested_at, version, updated_at
		FROM domain_inbound_modes WHERE domain = ?`, change.Domain))
	if errors.Is(err, sql.ErrNoRows) {
		return DomainInboundState{}, ErrDomainInboundStateNotFound
	}
	if err != nil {
		return DomainInboundState{}, err
	}
	if current.Version != change.ExpectedVersion {
		return DomainInboundState{}, ErrDomainInboundVersion
	}

	now := time.Now().UTC()
	requestedAt := now
	dnsMatch := ""
	if !change.DNSMatchAt.IsZero() {
		dnsMatch = formatTime(change.DNSMatchAt)
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE domain_inbound_modes
		SET desired_mode = ?, effective_mode = ?, transition_status = ?,
		    dns_match_at = ?, transition_requested_at = ?, version = version + 1,
		    updated_at = ?
		WHERE domain = ? AND version = ?`,
		change.DesiredMode, change.EffectiveMode, change.TransitionStatus,
		dnsMatch, formatTime(requestedAt), formatTime(now), change.Domain, change.ExpectedVersion)
	if err != nil {
		return DomainInboundState{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return DomainInboundState{}, ErrDomainInboundVersion
	}
	if change.DesiredMode == InboundModeForwardAll {
		if _, err := tx.ExecContext(ctx, `UPDATE member_domains SET forward_to = ? WHERE domain = ?`, encryptedForward, change.Domain); err != nil {
			return DomainInboundState{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO domain_inbound_mode_events
		(domain, actor_did, from_desired_mode, from_effective_mode,
		 to_desired_mode, to_effective_mode, transition_status, reason, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, change.Domain, change.ActorDID,
		current.DesiredMode, current.EffectiveMode, change.DesiredMode,
		change.EffectiveMode, change.TransitionStatus, strings.TrimSpace(change.Reason), formatTime(now)); err != nil {
		return DomainInboundState{}, err
	}
	if err := tx.Commit(); err != nil {
		return DomainInboundState{}, err
	}
	return s.GetDomainInboundState(ctx, change.Domain)
}
