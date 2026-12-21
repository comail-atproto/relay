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

// MemberWithDomainSummary is a member paired with its domain names (no key material).
type MemberWithDomainSummary struct {
	Member
	Domains []string
}

// membersWithDomainsSelect and scanMembersWithDomains must keep their
// column order in sync; individual queries append filtering and ordering.
const membersWithDomainsSelect = `SELECT m.did, m.status, m.suspend_reason, m.hourly_limit, m.daily_limit, m.did_verified, m.terms_accepted_at, m.terms_version, m.plan, m.account_class, m.created_at, m.updated_at,
	        m.contact_email, m.email_verified, m.founding_member, m.domain_cap_override,
	        COALESCE(GROUP_CONCAT(md.domain, ','), '')
	 FROM members m LEFT JOIN member_domains md ON md.did = m.did`

const rosterMailSortJoin = ` LEFT JOIN mail_sort ON mail_sort.did = m.did`
const effectiveMemberStatus = `CASE WHEN mail_sort.held = 1 THEN 'suspended' ELSE m.status END`
const effectiveMemberUpdatedAt = `MAX(m.updated_at, COALESCE(mail_sort.updated_at, ''))`

// ListMembersWithDomains returns all members with their domain names, oldest first.
func (s *Store) ListMembersWithDomains(ctx context.Context) ([]MemberWithDomainSummary, error) {
	return s.listMemberRoster(ctx, membersWithDomainsSelect+` GROUP BY m.did ORDER BY m.created_at ASC`, false, false)
}

// ListMembersWithDomainsFiltered applies status and case-insensitive SQL
// LIKE search across DID, domain and observed OAuth handle, oldest-created
// first. Contact email is encrypted and intentionally excluded from search.
func (s *Store) ListMembersWithDomainsFiltered(ctx context.Context, status, search string) ([]MemberWithDomainSummary, error) {
	var where []string
	var args []any
	if status != "" {
		where = append(where, effectiveMemberStatus+" = ?")
		args = append(args, status)
	}
	if q := strings.TrimSpace(search); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		where = append(where, `(LOWER(m.did) LIKE ? OR EXISTS (
			SELECT 1 FROM member_domains md2 WHERE md2.did = m.did AND LOWER(md2.domain) LIKE ?
		) OR EXISTS (
			SELECT 1 FROM oauth_signins os WHERE os.did = m.did AND LOWER(os.handle) LIKE ?
		))`)
		args = append(args, like, like, like)
	}
	query := membersWithDomainsSelect
	if status != "" {
		query += rosterMailSortJoin
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " GROUP BY m.did ORDER BY m.created_at ASC"

	return s.listMemberRoster(ctx, query, status != "", false, args...)
}

// ListMembersWithDomainsFilteredPage applies the same filters and orders
// by (created_at, DID) ascending. Return rows after the cursor timestamp,
// or after its DID when timestamps match. Limits outside 1..500 use 50.
func (s *Store) ListMembersWithDomainsFilteredPage(ctx context.Context, status, search string, hasCursor bool, curTime time.Time, curDID string, limit int) ([]MemberWithDomainSummary, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	var where []string
	var args []any
	if status != "" {
		where = append(where, effectiveMemberStatus+" = ?")
		args = append(args, status)
	}
	if q := strings.TrimSpace(search); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		where = append(where, `(LOWER(m.did) LIKE ? OR EXISTS (
			SELECT 1 FROM member_domains md2 WHERE md2.did = m.did AND LOWER(md2.domain) LIKE ?
		) OR EXISTS (
			SELECT 1 FROM oauth_signins os WHERE os.did = m.did AND LOWER(os.handle) LIKE ?
		))`)
		args = append(args, like, like, like)
	}
	if hasCursor {
		where = append(where, "(m.created_at > ? OR (m.created_at = ? AND m.did > ?))")
		ct := formatTime(curTime)
		args = append(args, ct, ct, curDID)
	}
	query := membersWithDomainsSelect
	if status != "" {
		query += rosterMailSortJoin
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " GROUP BY m.did ORDER BY m.created_at ASC, m.did ASC LIMIT ?"
	args = append(args, limit)

	return s.listMemberRoster(ctx, query, status != "", false, args...)
}

// ListSuspendedMembersWithDomains returns suspended members by latest
// member update first. Other member writes can also change updated_at.
func (s *Store) ListSuspendedMembersWithDomains(ctx context.Context) ([]MemberWithDomainSummary, error) {
	return s.listMemberRoster(ctx, membersWithDomainsSelect+rosterMailSortJoin+` WHERE `+effectiveMemberStatus+
		` = ? GROUP BY m.did ORDER BY `+effectiveMemberUpdatedAt+` DESC`, true, true, StatusSuspended)
}

// ListSuspendedMembersWithDomainsPage orders suspended members by
// (updated_at, DID) descending, strictly after the cursor in that order.
// Limits outside 1..500 use 50.
func (s *Store) ListSuspendedMembersWithDomainsPage(ctx context.Context, hasCursor bool, curTime time.Time, curDID string, limit int) ([]MemberWithDomainSummary, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where := []string{effectiveMemberStatus + " = ?"}
	args := []any{StatusSuspended}
	if hasCursor {
		where = append(where, "("+effectiveMemberUpdatedAt+" < ? OR ("+effectiveMemberUpdatedAt+" = ? AND m.did < ?))")
		ut := formatTime(curTime)
		args = append(args, ut, ut, curDID)
	}
	query := membersWithDomainsSelect + rosterMailSortJoin + " WHERE " + strings.Join(where, " AND ") +
		" GROUP BY m.did ORDER BY " + effectiveMemberUpdatedAt + " DESC, m.did DESC LIMIT ?"
	args = append(args, limit)

	return s.listMemberRoster(ctx, query, true, true, args...)
}

// ListMembersWithDomainsByDIDs fetches the requested members and their domains.
// Empty input returns no rows without querying; result order is unspecified.
func (s *Store) ListMembersWithDomainsByDIDs(ctx context.Context, dids []string) ([]MemberWithDomainSummary, error) {
	if len(dids) == 0 {
		return nil, nil
	}
	return s.listMemberRoster(ctx, membersWithDomainsSelect+` WHERE m.did IN (SELECT value FROM json_each(?)) GROUP BY m.did`, false, false, sqlIDs(dids))
}

func (s *Store) listMemberRoster(ctx context.Context, query string, filterByStatus, orderByUpdate bool, args ...any) ([]MemberWithDomainSummary, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if filterByStatus {
		// Relay timestamps and holds can change which accounts belong on the
		// page. Pass just the sort and filter data before loading page details.
		var mail string
		if err := tx.QueryRowContext(ctx, `SELECT json_group_object(member_did, json_array(held, updated_at)) FROM (
			SELECT member_did, MAX(held) AS held, MAX(updated_at) AS updated_at FROM (
				SELECT member_did, 1 AS held, held_at AS updated_at FROM member_mail_holds
				UNION ALL
				SELECT member_did, 0, mail_updated_at FROM member_mail_state WHERE ? AND mail_updated_at <> ''
			) GROUP BY member_did
		)`, orderByUpdate).Scan(&mail); err != nil {
			return nil, fmt.Errorf("read roster mail status: %w", err)
		}
		query = `WITH mail_sort AS MATERIALIZED (
			SELECT key AS did, value ->> 0 AS held, value ->> 1 AS updated_at FROM json_each(?)
		) ` + query
		args = append([]any{mail}, args...)
	}
	rows, err := s.accountsDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list member roster: %w", err)
	}
	defer rows.Close()
	return s.scanMembersWithDomains(ctx, tx, rows)
}

// scanMembersWithDomains reads the shared columns and domain CSV, then
// decrypts contact email. Legacy plaintext values remain readable.
func (s *Store) scanMembersWithDomains(ctx context.Context, tx *sql.Tx, rows *sql.Rows) ([]MemberWithDomainSummary, error) {
	var result []MemberWithDomainSummary
	var dids, updated []string
	for rows.Next() {
		var mwd MemberWithDomainSummary
		var createdAt, updatedAt, termsAcceptedAt, domainCSV string
		var didVerified, emailVerified, foundingMember int
		if err := rows.Scan(
			&mwd.DID, &mwd.Status, &mwd.SuspendReason,
			&mwd.HourlyLimit, &mwd.DailyLimit, &didVerified,
			&termsAcceptedAt, &mwd.TermsVersion, &mwd.Plan, &mwd.AccountClass,
			&createdAt, &updatedAt,
			&mwd.ContactEmail, &emailVerified, &foundingMember, &mwd.DomainCapOverride,
			&domainCSV,
		); err != nil {
			return nil, fmt.Errorf("scan member with domains: %w", err)
		}
		decEmail, derr := s.decryptPrivateText(mwd.ContactEmail, "members", "contact_email", mwd.DID)
		if derr != nil {
			return nil, fmt.Errorf("list-members decrypt contact_email did=%s: %w", mwd.DID, derr)
		}
		mwd.ContactEmail = decEmail
		mwd.DIDVerified = didVerified != 0
		mwd.EmailVerified = emailVerified != 0
		mwd.FoundingMember = foundingMember != 0
		mwd.TermsAcceptedAt = parseTime(termsAcceptedAt)
		mwd.CreatedAt = parseTime(createdAt)
		if domainCSV != "" {
			mwd.Domains = strings.Split(domainCSV, ",")
		}
		result = append(result, mwd)
		dids, updated = append(dids, mwd.DID), append(updated, updatedAt)
	}
	if err := rows.Err(); err != nil || len(result) == 0 {
		return result, err
	}
	err := readMemberMailBatch(ctx, tx, dids, func(i int, mail memberMailState) {
		mail.apply(&result[i].Member, updated[i])
	})
	return result, err
}

// FoundingMemberSummary includes identity, limits and enrollment time
// without contact email or key material.
type FoundingMemberSummary struct {
	DID         string
	Domains     []string
	HourlyLimit int
	DailyLimit  int
	Plan        string
	CreatedAt   time.Time
}

// ListFoundingMembers reads the explicit founding_member flag, ordered
// by member creation time. Later limit changes do not alter membership.
func (s *Store) ListFoundingMembers(ctx context.Context) ([]FoundingMemberSummary, error) {
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT m.did, m.hourly_limit, m.daily_limit, m.plan, m.created_at,
		        COALESCE(GROUP_CONCAT(md.domain, ','), '')
		 FROM members m
		 LEFT JOIN member_domains md ON md.did = m.did
		 WHERE m.founding_member = 1
		 GROUP BY m.did
		 ORDER BY m.created_at ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list founding members: %w", err)
	}
	defer rows.Close()

	var result []FoundingMemberSummary
	for rows.Next() {
		var fm FoundingMemberSummary
		var createdAt, domainCSV string
		if err := rows.Scan(&fm.DID, &fm.HourlyLimit, &fm.DailyLimit, &fm.Plan, &createdAt, &domainCSV); err != nil {
			return nil, fmt.Errorf("scan founding member: %w", err)
		}
		fm.CreatedAt = parseTime(createdAt)
		if domainCSV != "" {
			fm.Domains = strings.Split(domainCSV, ",")
		}
		result = append(result, fm)
	}
	return result, rows.Err()
}

func (s *Store) GetMember(ctx context.Context, did string) (*Member, error) {
	return s.getMember(ctx, s.accountsDB, s.db, did)
}

func (s *Store) getMember(ctx context.Context, accounts, relay rowQuerier, did string) (*Member, error) {
	row := accounts.QueryRowContext(ctx,
		`SELECT did, status, suspend_reason, hourly_limit, daily_limit, did_verified, terms_accepted_at, terms_version, plan, account_class, created_at, updated_at,
		        contact_email, email_verified, email_verify_token, email_verify_expires, pending_email, founding_member, domain_cap_override
		 FROM members WHERE did = ?`, did,
	)
	m, updatedAt, err := scanMemberWithAccount(row)
	if err != nil || m == nil {
		return m, err
	}
	mail, err := s.readEffectiveMemberMailState(ctx, accounts, relay, did)
	if err != nil {
		return nil, fmt.Errorf("read member mail state: %w", err)
	}
	mail.apply(m, updatedAt)
	// Read encrypted contact and pending email while retaining compatibility
	// with plaintext rows and empty values.
	if m.ContactEmail, err = s.decryptPrivateText(m.ContactEmail, "members", "contact_email", m.DID); err != nil {
		return nil, fmt.Errorf("decrypt members.contact_email did=%s: %w", did, err)
	}
	if m.PendingEmail, err = s.decryptPrivateText(m.PendingEmail, "members", "pending_email", m.DID); err != nil {
		return nil, fmt.Errorf("decrypt members.pending_email did=%s: %w", did, err)
	}
	return m, nil
}

func (s *Store) ListMembers(ctx context.Context) ([]Member, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT did, status, suspend_reason, hourly_limit, daily_limit, did_verified, terms_accepted_at, terms_version, plan, account_class, created_at, updated_at, founding_member, domain_cap_override
		 FROM members ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list members: %w", err)
	}
	defer rows.Close()

	var members []Member
	var dids, updated []string
	for rows.Next() {
		m, stamp, err := scanMember(rows)
		if err != nil {
			return nil, err
		}
		members = append(members, *m)
		dids, updated = append(dids, m.DID), append(updated, stamp)
	}
	if err := rows.Err(); err != nil || len(members) == 0 {
		return members, err
	}
	err = readMemberMailBatch(ctx, tx, dids, func(i int, mail memberMailState) {
		members[i].SendCount = mail.sendCount
		members[i].UpdatedAt = parseTime(max(updated[i], mail.updatedAt))
	})
	return members, err
}

func (s *Store) notifyMemberStatusEffect(ctx context.Context, tx *sql.Tx, did, previous, current, reason string, id int64) error {
	if s.memberStateNotifier == nil || previous == current {
		return nil
	}
	if err := s.memberStateNotifier.NotifyMemberStatusTransition(ctx, tx, MemberStatusTransition{
		MemberDID: did, PreviousStatus: previous, CurrentStatus: current, Reason: reason, AccountEffectID: id,
	}); err != nil {
		return fmt.Errorf("%w: member status: %w", ErrMemberStateNotification, err)
	}
	return nil
}

// normalizedAccountClass supplies the safe standard default at creation time
// while keeping the persisted set closed. The empty case is deliberately not
// accepted by SetMemberAccountClassAudited: operator changes must be explicit.
func normalizedAccountClass(accountClass string) (string, error) {
	if accountClass == "" {
		return AccountClassStandard, nil
	}
	if _, ok := ValidAccountClasses[accountClass]; !ok {
		return "", fmt.Errorf("invalid account class %q (want standard or enterprise)", accountClass)
	}
	return accountClass, nil
}

// validWarmingOverrides keeps persisted overrides within the tier resolver's
// accepted set. Literals avoid importing relay from the lower store layer.
var validWarmingOverrides = map[string]struct{}{
	"warming": {},
	"ramping": {},
	"warmed":  {},
}

// SetMemberWarmingOverride accepts only warming, ramping or warmed.
// An update matching no member is not an error.
func (s *Store) SetMemberWarmingOverride(ctx context.Context, did, tier string) error {
	if _, ok := validWarmingOverrides[tier]; !ok {
		return fmt.Errorf("invalid warming override %q (want one of warming, ramping, warmed)", tier)
	}
	return s.setMemberWarmingOverride(ctx, did, tier)
}

func (s *Store) setMemberWarmingOverride(ctx context.Context, did, tier string) error {
	_, err := s.execMailForMember(ctx, did,
		`INSERT INTO member_mail_state (member_did, warming_override, mail_updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT (member_did) DO UPDATE SET warming_override = excluded.warming_override, mail_updated_at = excluded.mail_updated_at`,
		did, tier, formatTime(time.Now().UTC()),
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("set member warming override: %w", err)
	}
	return nil
}

// ClearMemberWarmingOverride clears the tier pin and updates updated_at,
// including when the override was already empty.
func (s *Store) ClearMemberWarmingOverride(ctx context.Context, did string) error {
	return s.setMemberWarmingOverride(ctx, did, "")
}

// memberChild names a table holding member-owned rows and the column that
// ties each row to a member's DID.
type memberChild struct{ table, col string }

// memberFKTables holds account children cleared by both deletion paths.
// member_domains is handled separately after send-test cleanup.
var memberFKTables = []memberChild{
	{"api_keys", "member_did"},
	{"app_grants", "member_did"},
}

// sentinelSenderTables holds scoring data removed during sender erasure.
var sentinelSenderTables = []memberChild{
	{"sentinel_profiles", "member_did"},
	{"sentinel_window_fingerprints", "member_did"},
	{"sentinel_recipient_attempts", "member_did"},
	{"sentinel_alerts", "member_did"},
	{"sentinel_overrides", "member_did"},
	{"sentinel_window_recipient_domains", "member_did"},
	{"sentinel_hourly_baselines", "member_did"},
}

// memberPreserveFKTables records retention exceptions for the FK coverage
// test. It is currently empty; retained suppression and audit rows have no
// member foreign key and receive separate erasure handling.
var memberPreserveFKTables = map[string]string{}

// memberPurgeTables holds member-owned rows without a member foreign key.
// Delete webhook deliveries before their referenced endpoints. Suppressions,
// OAuth signins and member review notes retain their separate audit or
// retention handling and are deliberately absent.
var memberPurgeTables = append([]memberChild{
	{"messages", "member_did"},
	{"feedback_events", "member_did"},
	// Support tiers sit in the Relay database while members sit in the
	// Accounts database, so cleanup cannot rely on a foreign key cascade.
	{"member_support_tiers", "member_did"},
	{"pds_submission_accounting", "member_did"},
	{"pds_local_delivery_targets", "member_did"},
	{"rate_counters", "member_did"},
	{"bypass_dids", "did"},
	{"inbound_messages", "member_did"},
	{"webhook_deliveries", "member_did"},
	{"webhook_endpoints", "member_did"},
	// Replay claims hold recipient hashes and have no value once the member
	// is gone. Self-service erasure retains its anonymized FBL claims.
	{"verp_bounce_claims", "member_did"},
	{"fbl_report_claims", "member_did"},
}, memberMailPurgeTables...)

func deleteMemberMailRows(ctx context.Context, tx *sql.Tx, did string, domains []string) error {
	for _, domain := range domains {
		if err := deleteDomainMailRows(ctx, tx, did, domain); err != nil {
			return err
		}
	}
	for _, d := range memberPurgeTables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+d.table+" WHERE "+d.col+" = ?", did); err != nil {
			return fmt.Errorf("delete from %s: %w", d.table, err)
		}
	}
	// Settled charges are safe to erase with the member. Pending rows stay:
	// the settlement worker still needs the record of what Accounts may
	// debit, and it drops them once acknowledged.
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_usage WHERE payer_did = ? AND settled_seq > 0`, did); err != nil {
		return fmt.Errorf("delete settled credit_usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM credit_budget_accounts WHERE did = ?`, did); err != nil {
		return fmt.Errorf("delete credit_budget_accounts: %w", err)
	}
	return deleteInboxDeliverySender(ctx, tx, did)
}

func (s *Store) IncrementSendCount(ctx context.Context, did string) error {
	_, err := s.execMailForMember(ctx, did,
		`INSERT INTO member_mail_state (member_did, send_count, mail_updated_at)
		 VALUES (?, 1, ?)
		 ON CONFLICT (member_did) DO UPDATE SET send_count = send_count + 1, mail_updated_at = excluded.mail_updated_at`,
		did, formatTime(time.Now().UTC()),
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return s.recordIfBusy("increment_send_count", err)
}

func scanMember(sc scanner) (*Member, string, error) {
	var m Member
	var createdAt, updatedAt, termsAcceptedAt string
	var didVerified, foundingMember int

	err := sc.Scan(
		&m.DID, &m.Status, &m.SuspendReason,
		&m.HourlyLimit, &m.DailyLimit, &didVerified,
		&termsAcceptedAt, &m.TermsVersion, &m.Plan, &m.AccountClass,
		&createdAt, &updatedAt, &foundingMember, &m.DomainCapOverride,
	)
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("scan member: %w", err)
	}

	m.DIDVerified = didVerified != 0
	m.FoundingMember = foundingMember != 0
	m.TermsAcceptedAt = parseTime(termsAcceptedAt)
	m.CreatedAt = parseTime(createdAt)
	return &m, updatedAt, nil
}

// scanMemberWithAccount reads GetMember's account columns. Contact and
// pending email are decrypted by GetMember after this scan.
func scanMemberWithAccount(sc scanner) (*Member, string, error) {
	var m Member
	var createdAt, updatedAt, termsAcceptedAt, emailVerifyExpires string
	var didVerified, emailVerified, foundingMember int

	err := sc.Scan(
		&m.DID, &m.Status, &m.SuspendReason,
		&m.HourlyLimit, &m.DailyLimit, &didVerified,
		&termsAcceptedAt, &m.TermsVersion, &m.Plan, &m.AccountClass,
		&createdAt, &updatedAt,
		&m.ContactEmail, &emailVerified, &m.EmailVerifyToken, &emailVerifyExpires,
		&m.PendingEmail, &foundingMember, &m.DomainCapOverride,
	)
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("scan member with account: %w", err)
	}

	m.DIDVerified = didVerified != 0
	m.EmailVerified = emailVerified != 0
	m.FoundingMember = foundingMember != 0
	m.TermsAcceptedAt = parseTime(termsAcceptedAt)
	m.CreatedAt = parseTime(createdAt)
	m.EmailVerifyExpires = parseTime(emailVerifyExpires)
	return &m, updatedAt, nil
}

func (s *Store) notifyMemberStatusTransition(ctx context.Context, tx *sql.Tx, did, previous, current, reason string) error {
	return s.notifyMemberStatusEffect(ctx, tx, did, previous, current, reason, 0)
}
