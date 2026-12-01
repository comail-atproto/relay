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

func (s *Store) InsertMember(ctx context.Context, m *Member) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.insertMemberTx(ctx, tx, m); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertMemberTx(ctx context.Context, tx *sql.Tx, m *Member) error {
	plan := m.Plan
	if plan == "" {
		plan = PlanSelfHost
	}
	accountClass, err := normalizedAccountClass(m.AccountClass)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO members (did, status, suspend_reason, hourly_limit, daily_limit, did_verified, terms_accepted_at, terms_version, plan, account_class, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.DID, m.Status, m.SuspendReason, m.HourlyLimit, m.DailyLimit,
		boolToInt(m.DIDVerified),
		formatTime(m.TermsAcceptedAt), m.TermsVersion,
		plan, accountClass,
		formatTime(m.CreatedAt), formatTime(m.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert member: %w", err)
	}
	if m.SendCount != 0 {
		_, err = s.fixtureMailExec(ctx, tx, `INSERT INTO member_mail_state (member_did, send_count) VALUES (?, ?)`, m.DID, m.SendCount)
	}
	return err
}

func (s *Store) EnrollMember(ctx context.Context, member *Member, domain *MemberDomain) error {
	return s.enrollMember(ctx, member, domain, false)
}

func (s *Store) EnrollVerifiedMember(ctx context.Context, member *Member, domain *MemberDomain) error {
	return s.enrollMember(ctx, member, domain, true)
}

func (s *Store) enrollMember(ctx context.Context, member *Member, domain *MemberDomain, recordVerified bool) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("enroll begin tx: %w", err)
	}
	defer tx.Rollback()

	if member != nil {
		if err := s.insertMemberTx(ctx, tx, member); err != nil {
			return fmt.Errorf("enroll member: %w", err)
		}
	}
	if err := s.insertMemberDomainTx(ctx, tx, domain); err != nil {
		return fmt.Errorf("enroll domain: %w", err)
	}

	if recordVerified {
		if err := s.recordDomainVerifiedTx(ctx, tx, domain.DID, domain.Domain); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (s *Store) UpdateMemberStatus(ctx context.Context, did, status, reason string) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin member status update: %w", err)
	}
	defer tx.Rollback()

	previousStatus, err := s.readMemberStatus(ctx, tx, tx, did)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read member status before update: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE members SET status = ?, suspend_reason = ?, updated_at = ? WHERE did = ?`,
		status, reason, formatTime(time.Now().UTC()), did,
	)
	if err != nil {
		return err
	}
	// Hosted mailboxes can accumulate abuse reports before they have ever used Relay as a product.
	if s.inboxSendersEnabled.Load() && (status == StatusSuspended || status == StatusActive) {
		suspended := ""
		if status == StatusSuspended {
			suspended = "suspended"
		}
		if _, err := tx.ExecContext(ctx, "UPDATE delivery_senders SET inbox_suspended=? WHERE did=? AND inbox_first_seen<>''", suspended, did); err != nil {
			return err
		}
	}
	// Explicit reactivation has always cleared the sending suspension.
	if status == StatusActive {
		if _, err := tx.ExecContext(ctx, `DELETE FROM member_mail_holds WHERE member_did = ?`, did); err != nil {
			return err
		}
	}
	if previousStatus != "" {
		current, err := s.readMemberStatus(ctx, tx, tx, did)
		if err != nil {
			return err
		}
		if err := s.notifyMemberStatusTransition(ctx, tx, did, previousStatus, current, reason); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit member status update: %w", err)
	}
	return nil
}

func (s *Store) SetMemberAccountClassAudited(ctx context.Context, did, accountClass, actor, actorSource, reason string) (bool, error) {
	if did == "" {
		return false, fmt.Errorf("set member account class audited: did required")
	}
	if _, ok := ValidAccountClasses[accountClass]; !ok {
		return false, fmt.Errorf("invalid account class %q (want standard or enterprise)", accountClass)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return false, fmt.Errorf("set member account class audited: reason required")
	}
	if actor == "" {
		actor = "unknown"
	}
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return false, fmt.Errorf("begin account class audit transaction: %w", err)
	}
	defer tx.Rollback()
	var oldClass string
	if err := tx.QueryRowContext(ctx, `SELECT account_class FROM members WHERE did = ?`, did).Scan(&oldClass); err != nil {
		return false, fmt.Errorf("read member account class: %w", err)
	}
	if oldClass == accountClass {
		return false, nil
	}
	now := formatTime(time.Now().UTC())
	detail := fmt.Sprintf("account class changed from %q to %q: %s", oldClass, accountClass, reason)
	if _, err := tx.ExecContext(ctx, `UPDATE members SET account_class = ?, updated_at = ? WHERE did = ?`, accountClass, now, did); err != nil {
		return false, fmt.Errorf("set member account class: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO member_review_notes (member_did, action, actor, note, reviewed_at) VALUES (?, ?, ?, ?, ?)`,
		did, ReviewActionAccountClassSet, actor, detail, now); err != nil {
		return false, fmt.Errorf("insert member account class review note: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO operator_action_audit (actor, actor_source, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		actor, actorSource, "account_class.set", did, detail, now); err != nil {
		return false, fmt.Errorf("insert member account class operator audit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit member account class audit: %w", err)
	}
	return true, nil
}

func (s *Store) DeleteMember(ctx context.Context, did string) error {
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		return fmt.Errorf("delete begin tx: %w", err)
	}
	defer tx.Rollback()
	if err := checkMemberInboxUse(ctx, tx, did); err != nil {
		return err
	}
	if err := deleteMemberRows(ctx, tx, did); err != nil {
		return err
	}
	return tx.Commit()
}

func deleteMemberRows(ctx context.Context, tx *sql.Tx, did string) error {
	// send_test_results is keyed by domain; clear it before member_domains.
	domains, err := memberDomainNames(ctx, tx, did)
	if err != nil {
		return err
	}
	if err := deleteMemberMailRows(ctx, tx, did, domains); err != nil {
		return err
	}
	return deleteMemberAccountRows(ctx, tx, did)
}

func deleteMemberAccountRows(ctx context.Context, tx *sql.Tx, did string) error {
	for _, d := range memberFKTables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+d.table+" WHERE "+d.col+" = ?", did); err != nil {
			return fmt.Errorf("delete from %s: %w", d.table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM member_domains WHERE did = ?", did); err != nil {
		return fmt.Errorf("delete member domains: %w", err)
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM members WHERE did = ?`, did)
	return err
}

func (s *Store) UpdateMemberPlan(ctx context.Context, did, plan string) error {
	if _, ok := ValidMemberPlans[plan]; !ok {
		return fmt.Errorf("invalid plan %q (want one of self-host, personal, business, agency)", plan)
	}
	_, err := s.execAccountWrite(ctx,
		`UPDATE members SET plan = ?, updated_at = ? WHERE did = ?`,
		plan, formatTime(time.Now().UTC()), did,
	)
	if err != nil {
		return fmt.Errorf("update member plan: %w", err)
	}
	return nil
}

func (s *Store) TransitionNoDomainToPending(ctx context.Context, did string) (bool, error) {
	res, err := s.execAccountWrite(ctx,
		`UPDATE members SET status = ?, updated_at = ? WHERE did = ? AND status = ?`,
		StatusPending, formatTime(time.Now().UTC()), did, StatusNoDomain,
	)
	if err != nil {
		return false, fmt.Errorf("transition no_domain to pending: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("transition rows: %w", err)
	}
	return n > 0, nil
}
