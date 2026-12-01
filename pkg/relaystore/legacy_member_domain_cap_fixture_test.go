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

type DomainCapacity struct {
	Limit           int
	DefaultLimit    int
	MaximumLimit    int
	Override        *int
	VerifiedDomains int
	PendingDomains  int
}

func (s *Store) GetMemberDomainCapacity(ctx context.Context, did string) (*DomainCapacity, error) {
	m, err := s.GetMember(ctx, did)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrMemberNotFound
	}
	capacity := &DomainCapacity{Limit: m.DomainCap(), DefaultLimit: DefaultDomainCap(m.FoundingMember), MaximumLimit: MaxMemberDomainCap, Override: m.DomainCapOverride}
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM member_domains WHERE did = ?),
		(SELECT COUNT(*) FROM pending_enrollments WHERE did = ? AND expires_at > ?)`,
		did, did, formatTime(time.Now().UTC())).Scan(&capacity.VerifiedDomains, &capacity.PendingDomains); err != nil {
		return nil, err
	}
	return capacity, nil
}

func (s *Store) SetMemberDomainCapAudited(ctx context.Context, did string, limit *int, actor, actorSource, reason string) (bool, error) {
	reason = strings.TrimSpace(reason)
	if did == "" || actor == "" || actorSource == "" || reason == "" || (limit != nil && (*limit < 1 || *limit > MaxMemberDomainCap)) {
		return false, ErrInvalidMemberDomainCap
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var old sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT domain_cap_override FROM members WHERE did = ?`, did).Scan(&old); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrMemberNotFound
		}
		return false, err
	}
	if (limit == nil && !old.Valid) || (limit != nil && old.Valid && old.Int64 == int64(*limit)) {
		return false, nil
	}
	oldText, newText := "default", "default"
	if old.Valid {
		oldText = fmt.Sprint(old.Int64)
	}
	if limit != nil {
		newText = fmt.Sprint(*limit)
	}
	detail := fmt.Sprintf("domain limit changed from %s to %s: %s", oldText, newText, reason)
	action, review := "domain_cap.set", ReviewActionDomainCapSet
	if limit == nil {
		action, review = "domain_cap.reset", ReviewActionDomainCapReset
	}
	now := formatTime(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `UPDATE members SET domain_cap_override = ?, updated_at = ? WHERE did = ?`, limit, now, did); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at) VALUES (?, ?, ?, ?, ?)`, did, review, actor, detail, now); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO operator_action_audit (actor, actor_source, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)`, actor, actorSource, action, did, detail, now); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
