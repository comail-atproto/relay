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

const memberDomainColumns = `domain, did, api_key_hash, dkim_selector, forward_to, contact_email,
	attestation_rkey, created_at, api_key_regenerated_at, hourly_limit_override, daily_limit_override`

const domainMailColumns = `COALESCE(ds.api_key_last_used_at, ''), COALESCE(ds.warming_phase, ''),
	COALESCE(ds.warm_start_at, ''), COALESCE(ds.warming_override, '')`

func queryDomainMailState(ctx context.Context, relay sqlReader, columns, did string, names, ownershipIDs []string) (*sql.Rows, error) {
	rows, err := relay.QueryContext(ctx, `SELECT `+columns+`
		FROM json_each(?) ids LEFT JOIN domain_mail_state ds ON ds.domain = ids.value AND ds.member_did = ?
		AND ds.ownership_id = json_extract(?, '$[' || ids.key || ']') ORDER BY ids.key`,
		sqlIDs(names), did, sqlIDs(ownershipIDs))
	if err != nil {
		return nil, fmt.Errorf("read domain mail state: %w", err)
	}
	return rows, nil
}

func (s *Store) GetMemberDomain(ctx context.Context, domain string) (*MemberDomain, error) {
	return s.readSingleMemberDomain(ctx, " WHERE domain = ?", domain)
}

// GetOwnedMemberDomain checks the owner before reading the domain's mail state.
func (s *Store) GetOwnedMemberDomain(ctx context.Context, did, domain string) (*MemberDomain, error) {
	return s.readSingleMemberDomain(ctx, " WHERE did = ? AND domain = ?", did, domain)
}

func (s *Store) readSingleMemberDomain(ctx context.Context, filter string, values ...any) (*MemberDomain, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return s.getMemberDomain(ctx, s.accountsDB, tx, filter, values...)
}

func (s *Store) getMemberDomain(ctx context.Context, accounts, relay sqlReader, filter string, values ...any) (*MemberDomain, error) {
	domains, err := s.readMemberDomains(ctx, accounts, relay, filter, values...)
	if err != nil || len(domains) == 0 {
		return nil, err
	}
	return &domains[0], nil
}

// GetOwnedMemberDomainSelector reads only the current selector for a domain
// owned by did. Callers do not need access to the domain's private DKIM keys.
// It reads the accounts row on purpose: callers use a missing row as the
// "not enrolled in Builders" signal, even when Relay mail state (including
// an inbox-only or just-rotated keypair) already exists for the domain.
func (s *Store) GetOwnedMemberDomainSelector(ctx context.Context, did, domain string) (string, error) {
	var selector string
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT dkim_selector FROM member_domains WHERE did = ? AND domain = ?`, did, domain,
	).Scan(&selector)
	if err != nil {
		return "", err
	}
	return selector, nil
}

// GetOwnedMemberDomainSigningKeys reads the active keys for the enrollment
// that the SMTP session authenticated against.
func (s *Store) GetOwnedMemberDomainSigningKeys(ctx context.Context, did, domain, ownershipID string) (DomainSigningKeys, error) {
	var enrolledSelector string
	if err := s.accountsDB.QueryRowContext(ctx, `SELECT dkim_selector FROM member_domains
		WHERE did = ? AND domain = ? AND ownership_id = ? AND deletion_operation_id = ''`, did, domain, ownershipID).Scan(&enrolledSelector); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return DomainSigningKeys{}, ErrDomainNotFound
		}
		return DomainSigningKeys{}, err
	}
	keys, err := s.readDomainSigningKeys(ctx, s.db, domain, `SELECT selector, dkim_rsa_privkey, dkim_ed_privkey
		FROM domain_mail_state WHERE domain = ? AND member_did = ? AND ownership_id = ?`, domain, did, ownershipID)
	if keys.Selector == "" {
		keys.Selector = enrolledSelector
	}
	return keys, err
}

func (s *Store) ListMemberDomains(ctx context.Context, did string) ([]MemberDomain, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return s.readMemberDomains(ctx, s.accountsDB, tx, ` WHERE did = ? ORDER BY created_at ASC`, did)
}

func (s *Store) readMemberDomains(ctx context.Context, accounts, relay sqlReader, filter string, values ...any) ([]MemberDomain, error) {
	columns := memberDomainColumns + ", ownership_id"
	filter = strings.Replace(filter, " WHERE ", " WHERE deletion_operation_id = '' AND ", 1)
	rows, err := accounts.QueryContext(ctx, `SELECT `+columns+` FROM member_domains`+filter, values...)
	if err != nil {
		return nil, fmt.Errorf("list member domains: %w", err)
	}
	defer rows.Close()

	var domains []MemberDomain
	var names, ownershipIDs []string
	for rows.Next() {
		var d MemberDomain
		var createdAt, keyRegeneratedAt string
		fields := []any{&d.Domain, &d.DID, &d.APIKeyHash, &d.DKIMSelector, &d.ForwardTo, &d.ContactEmail, &d.AttestationRkey, &createdAt, &keyRegeneratedAt, &d.HourlyLimitOverride, &d.DailyLimitOverride}
		fields = append(fields, &d.OwnershipID)
		if err := rows.Scan(fields...); err != nil {
			return nil, fmt.Errorf("scan member domain: %w", err)
		}
		d.CreatedAt = parseTime(createdAt)
		d.KeyRegeneratedAt = parseTime(keyRegeneratedAt)
		domains = append(domains, d)
		names = append(names, d.Domain)
		ownershipIDs = append(ownershipIDs, d.OwnershipID)
	}
	if err := rows.Err(); err != nil || len(domains) == 0 {
		return domains, err
	}

	mail, err := queryDomainMailState(ctx, relay, "ds.dkim_rsa_privkey, ds.dkim_ed_privkey, "+domainMailColumns+", COALESCE(ds.selector, '')",
		domains[0].DID, names, ownershipIDs)
	if err != nil {
		return nil, err
	}
	defer mail.Close()
	for i := 0; mail.Next(); i++ {
		d := &domains[i]
		var lastUsedAt, warmStartAt, mailSelector string
		if err := mail.Scan(&d.DKIMRSAPriv, &d.DKIMEdPriv, &lastUsedAt, &d.WarmingPhase, &warmStartAt, &d.WarmingOverride, &mailSelector); err != nil {
			return nil, err
		}
		// An activated DKIM rotation updates only Relay mail state; the
		// accounts selector remains the enrollment-time value.
		if mailSelector != "" {
			d.DKIMSelector = mailSelector
		}
		d.LastUsedAt = parseTime(lastUsedAt)
		d.WarmStartAt = parseTime(warmStartAt)
		d.ContactEmail, err = s.decryptPrivateText(d.ContactEmail, "member_domains", "contact_email", d.Domain)
		if err != nil {
			return nil, fmt.Errorf("decrypt contact_email: %w", err)
		}
		d.DKIMRSAPriv, err = s.decryptPrivateDKIM(d.DKIMRSAPriv, d.Domain, "dkim_rsa_privkey")
		if err != nil {
			return nil, fmt.Errorf("decrypt dkim_rsa: %w", err)
		}
		d.DKIMEdPriv, err = s.decryptPrivateDKIM(d.DKIMEdPriv, d.Domain, "dkim_ed_privkey")
		if err != nil {
			return nil, fmt.Errorf("decrypt dkim_ed: %w", err)
		}
		d.ForwardTo, err = s.decryptPrivateText(d.ForwardTo, "member_domains", "forward_to", d.Domain)
		if err != nil {
			return nil, fmt.Errorf("decrypt forward_to: %w", err)
		}
	}
	return domains, mail.Err()
}

// UpdateDomainAPIKeyLastUsed stamps the current UTC time after legacy
// domain-key authentication. Callers treat timestamp updates as best effort
// so they do not block delivery. Unknown domains return an error.
func (s *Store) UpdateDomainAPIKeyLastUsed(ctx context.Context, domain string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE domain_mail_state SET api_key_last_used_at = ? WHERE domain = ?`,
		formatTime(time.Now().UTC()), domain,
	)
	if err != nil {
		return fmt.Errorf("update api_key_last_used_at: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update api_key_last_used_at rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	return nil
}

// ErrDomainNotFound covers both absent domains and domains owned by another
// DID. Callers must return the same response to prevent ownership enumeration.
var ErrDomainNotFound = errors.New("relaystore: domain not registered")

// ErrDomainAliasesActive prevents removing a domain while Relay aliases use it.
var ErrDomainAliasesActive = errors.New("relaystore: revoke active domain aliases before deletion")

// ErrDomainInboxActive prevents removing signing keys Inbox still uses.
var ErrDomainInboxActive = errors.New("relaystore: domain is still used by Inbox")

func deleteDomainMailRows(ctx context.Context, tx *sql.Tx, did, domain string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM send_test_results WHERE domain = ?`, domain); err != nil {
		return fmt.Errorf("delete send_test_results: %w", err)
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM domain_mail_state WHERE domain = ? AND member_did = ?`, domain, did)
	return err
}

// PauseDomain records a pause timestamp and reason. Repeated pauses refresh
// both fields but notify only on the first transition. The notifier runs in
// the same transaction so its failure rolls back the pause. Callers authorize
// domain access; unknown domains return an error.
func (s *Store) PauseDomain(ctx context.Context, domain, reason string) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin domain pause: %w", err)
	}
	defer tx.Rollback()

	var did, previousPausedAt string
	if err := tx.QueryRowContext(ctx,
		`SELECT member_did, paused_at FROM domain_mail_state WHERE domain = ?`, domain,
	).Scan(&did, &previousPausedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("domain %q not registered", domain)
		}
		return fmt.Errorf("read domain before pause: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE domain_mail_state SET paused_at = ?, pause_reason = ? WHERE domain = ?`,
		formatTime(time.Now().UTC()), reason, domain,
	)
	if err != nil {
		return fmt.Errorf("pause domain: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("pause domain rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	if s.memberStateNotifier != nil && previousPausedAt == "" {
		if err := s.memberStateNotifier.NotifyDomainPauseTransition(ctx, tx, DomainPauseTransition{
			MemberDID: did,
			Domain:    domain,
			Paused:    true,
			Reason:    reason,
		}); err != nil {
			return fmt.Errorf("%w: domain pause: %w", ErrMemberStateNotification, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit domain pause: %w", err)
	}
	return nil
}

// SetWarmupEligible enables or disables warmup eligibility for a registered
// domain. New enrollments default to disabled. Callers decide whether recorded
// DKIM evidence or an operator action permits enabling it.
func (s *Store) SetWarmupEligible(ctx context.Context, domain string, eligible bool) error {
	val := 0
	if eligible {
		val = 1
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE domain_mail_state SET warmup_eligible = ? WHERE domain = ?`,
		val, domain,
	)
	if err != nil {
		return fmt.Errorf("set warmup_eligible: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set warmup_eligible rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q not registered", domain)
	}
	return nil
}

// IsWarmupEligible reads the stored warmup-eligibility flag. Legacy rows
// receive an enabled default when the column is introduced; unknown domains
// return an error.
func (s *Store) IsWarmupEligible(ctx context.Context, domain string) (bool, error) {
	var v int
	row := s.db.QueryRowContext(ctx,
		`SELECT warmup_eligible FROM domain_mail_state WHERE domain = ?`,
		domain,
	)
	if err := row.Scan(&v); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("domain %q not registered", domain)
		}
		return false, fmt.Errorf("query warmup_eligible: %w", err)
	}
	return v != 0, nil
}

// ErrDomainPauseChanged requires the operator to reload the pause before retrying.
var ErrDomainPauseChanged = errors.New("domain owner or pause changed")

// UnpauseDomain clears pause metadata and notifies only when previously paused.
func (s *Store) UnpauseDomain(ctx context.Context, domain string) error {
	return s.unpauseDomain(ctx, domain, nil)
}

type domainPauseReview struct {
	did, previousReason, actor, reason string
	pausedAt                           time.Time
}

// UnpauseDomainAudited clears the reviewed pause and writes its audit row atomically.
func (s *Store) UnpauseDomainAudited(ctx context.Context, did, domain string, pausedAt time.Time, previousReason, actor, reason string) error {
	reason = strings.TrimSpace(reason)
	if did == "" || domain == "" || pausedAt.IsZero() || actor == "" || reason == "" || len(reason) > 2000 {
		return fmt.Errorf("unpause requires an owner, current pause, actor and reason")
	}
	return s.unpauseDomain(ctx, domain, &domainPauseReview{did, previousReason, actor, reason, pausedAt})
}

func (s *Store) unpauseDomain(ctx context.Context, domain string, review *domainPauseReview) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin domain unpause: %w", err)
	}
	defer tx.Rollback()

	var did, previousPausedAt, previousReason, ownershipID string
	if err := tx.QueryRowContext(ctx,
		`SELECT member_did, paused_at, pause_reason, ownership_id FROM domain_mail_state WHERE domain = ?`, domain,
	).Scan(&did, &previousPausedAt, &previousReason, &ownershipID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if review != nil {
				return ErrDomainPauseChanged
			}
			return fmt.Errorf("domain %q not registered", domain)
		}
		return fmt.Errorf("read domain before unpause: %w", err)
	}
	if review != nil {
		if review.did != did || previousPausedAt != formatTime(review.pausedAt) || previousReason != review.previousReason {
			return ErrDomainPauseChanged
		}
		var currentOwner bool
		if err := s.accountsDB.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM member_domains WHERE did = ? AND domain = ? AND ownership_id = ?
			AND deletion_operation_id = '')`, did, domain, ownershipID).Scan(&currentOwner); err != nil {
			return fmt.Errorf("check domain owner before unpause: %w", err)
		}
		if !currentOwner {
			return ErrDomainPauseChanged
		}
		if err := recordOperatorAction(ctx, tx, review.actor, "atproto", "domain.unpause", domain, review.reason, formatTime(time.Now().UTC())); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE domain_mail_state SET paused_at = '', pause_reason = '' WHERE domain = ?`, domain); err != nil {
		return fmt.Errorf("unpause domain: %w", err)
	}
	if s.memberStateNotifier != nil && previousPausedAt != "" {
		if err := s.memberStateNotifier.NotifyDomainPauseTransition(ctx, tx, DomainPauseTransition{
			MemberDID: did, Domain: domain, Paused: false, Reason: previousReason,
		}); err != nil {
			return fmt.Errorf("%w: domain unpause: %w", ErrMemberStateNotification, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit domain unpause: %w", err)
	}
	return nil
}

// GetDomainPauseInfo returns the stored pause time and reason. Empty or
// malformed timestamps return paused=false; malformed rows retain the reason
// for diagnostics. Callers use paused, since reasons may also be empty on
// valid paused rows. Unknown domains return an error.
func (s *Store) GetDomainPauseInfo(ctx context.Context, domain string) (pausedAt time.Time, reason string, paused bool, err error) {
	var pausedAtStr, pauseReason string
	row := s.db.QueryRowContext(ctx,
		`SELECT paused_at, pause_reason FROM domain_mail_state WHERE domain = ?`,
		domain,
	)
	if err := row.Scan(&pausedAtStr, &pauseReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, "", false, fmt.Errorf("domain %q not registered", domain)
		}
		return time.Time{}, "", false, fmt.Errorf("query pause info: %w", err)
	}
	if pausedAtStr == "" {
		return time.Time{}, "", false, nil
	}
	t, parseErr := time.Parse(time.RFC3339, pausedAtStr)
	if parseErr != nil {
		// Bad row content — treat as not paused rather than blocking the
		// caller on a malformed timestamp. The reason is still surfaced
		// for diagnostic value if the caller logs the return value.
		return time.Time{}, pauseReason, false, nil
	}
	return t, pauseReason, true, nil
}

// GetMemberByDomain returns the member and domain record for a given domain name.
// Returns (nil, nil, nil) if the domain is not found.
func (s *Store) GetMemberByDomain(ctx context.Context, domain string) (*Member, *MemberDomain, error) {
	accounts, err := s.accountsDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer accounts.Rollback()
	d, err := s.getMemberDomain(ctx, accounts, s.db, " WHERE domain = ?", domain)
	if err != nil || d == nil {
		return nil, nil, err
	}
	m, err := s.getMember(ctx, accounts, s.db, d.DID)
	return m, d, err
}

// GetMemberWithDomains returns a member and all their registered domains.
// Returns (nil, nil, nil) if the DID is not found.
func (s *Store) GetMemberWithDomains(ctx context.Context, did string) (*Member, []MemberDomain, error) {
	accounts, err := s.accountsDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer accounts.Rollback()
	m, err := s.getMember(ctx, accounts, s.db, did)
	if err != nil || m == nil {
		return nil, nil, err
	}
	domains, err := s.readMemberDomains(ctx, accounts, s.db, ` WHERE did = ? ORDER BY created_at ASC`, did)
	return m, domains, err
}

// GetDomainWarmingState reads a warming phase and start time for the
// (domain, did) pair. An empty phase is valid initial state. Missing or
// unowned domains return an error; the domain primary key alone does not
// authorize access.
func (s *Store) GetDomainWarmingState(ctx context.Context, did, domain string) (string, time.Time, error) {
	var phase, startAt string
	row := s.db.QueryRowContext(ctx,
		`SELECT warming_phase, warm_start_at FROM domain_mail_state WHERE domain = ? AND member_did = ?`,
		domain, did,
	)
	if err := row.Scan(&phase, &startAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", time.Time{}, fmt.Errorf("domain %q (did=%s) not registered", domain, did)
		}
		return "", time.Time{}, fmt.Errorf("query warming state: %w", err)
	}
	return phase, parseTime(startAt), nil
}

// SetDomainWarmingOverride stores an allowed tier for the (domain, did) pair,
// independently of the account override and other domains. Missing or unowned
// domains return an error.
func (s *Store) SetDomainWarmingOverride(ctx context.Context, did, domain, tier string) error {
	if _, ok := validWarmingOverrides[tier]; !ok {
		return fmt.Errorf("invalid warming override %q (want one of warming, ramping, warmed)", tier)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE domain_mail_state SET warming_override = ? WHERE domain = ? AND member_did = ?`,
		tier, domain, did,
	)
	if err != nil {
		return fmt.Errorf("set domain warming override: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set domain warming override rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q (did=%s) not registered", domain, did)
	}
	return nil
}

// ClearDomainWarmingOverride clears the (domain, did) override so resolution
// uses the account override and then domain age. Missing or unowned domains
// return an error.
func (s *Store) ClearDomainWarmingOverride(ctx context.Context, did, domain string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE domain_mail_state SET warming_override = '' WHERE domain = ? AND member_did = ?`,
		domain, did,
	)
	if err != nil {
		return fmt.Errorf("clear domain warming override: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear domain warming override rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q (did=%s) not registered", domain, did)
	}
	return nil
}

// AdvanceDomainWarming stores the caller's phase without validating its
// vocabulary. It initializes warm_start_at to the current UTC time only when
// empty, in the same UPDATE. Missing or unowned (domain, did) pairs return
// an error.
func (s *Store) AdvanceDomainWarming(ctx context.Context, did, domain, newPhase string) error {
	now := formatTime(time.Now().UTC())
	res, err := s.db.ExecContext(ctx,
		`UPDATE domain_mail_state
		    SET warming_phase = ?,
		        warm_start_at = CASE WHEN warm_start_at = '' THEN ? ELSE warm_start_at END
		  WHERE domain = ? AND member_did = ?`,
		newPhase, now, domain, did,
	)
	if err != nil {
		return fmt.Errorf("advance warming: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("advance warming rows: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("domain %q (did=%s) not registered", domain, did)
	}
	return nil
}
