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

// Status values are persisted in operator_warmup_sends.status.
const (
	OpWarmupQueued          = "queued"
	OpWarmupSent            = "sent"
	OpWarmupBounced         = "bounced"
	OpWarmupDeferred        = "deferred"
	OpWarmupFailed          = "failed"
	OpWarmupDeliveryUnknown = "delivery_unknown"
)

// WarmupSeed is one address that receives operator warmup emails.
type WarmupSeed struct {
	Email     string
	Active    bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Warmup kinds identify the shared platform or a member sending domain.
// Our-domain rows carry the member DID in SenderDID.
const (
	OpWarmupSharedPlatform = "shared_platform"
	OpWarmupOurDomain      = "our_domain"
	// OpDomainAuthTest identifies historical customer authentication tests;
	// new writes reject them and reads exclude them from operator warming.
	OpDomainAuthTest = "domain_auth_test"
)

// ErrOperatorWarmupDomainNotOwned rejects writes outside the deployment
// allowlist. Storage enforces this boundary even if the sender misses it.
var ErrOperatorWarmupDomainNotOwned = errors.New("operator warmup sender domain is not allowlisted")

// ErrDomainAuthTestWarmupLedger rejects customer authentication tests. Their
// retention and erasure belong to send_test_results; a second copy here would
// leave customer PII outside that lifecycle.
var ErrDomainAuthTestWarmupLedger = errors.New("domain authentication tests belong in send_test_results")

// warmupOnlyClause restricts reads to allowlisted operator warmup domains.
// An empty allowlist returns no rows. The message-ID check also hides historical
// customer tests mislabeled as our_domain, without deleting those records.
func (s *Store) warmupOnlyClause() (string, []any) {
	if len(s.operatorWarmupDomains) == 0 {
		return "0", nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(s.operatorWarmupDomains)), ",")
	args := make([]any, len(s.operatorWarmupDomains))
	for i, domain := range s.operatorWarmupDomains {
		args[i] = domain
	}
	return "kind IN ('shared_platform', 'our_domain') AND message_id NOT LIKE '%.test-send@%' AND lower(sender_domain) IN (" + placeholders + ")", args
}

// WarmupSenderDomains returns a defensive copy of the deployment-scoped
// sender domains used by store writes and dashboard reads.
func (s *Store) WarmupSenderDomains() []string {
	out := make([]string, len(s.operatorWarmupDomains))
	copy(out, s.operatorWarmupDomains)
	return out
}

// OperatorWarmupSend records operator warming from enqueue through delivery.
// Customer authentication tests are rejected on write and excluded on read.
type OperatorWarmupSend struct {
	ID              int64
	MessageID       string
	Recipient       string
	RecipientDomain string
	SenderDomain    string
	FromAddr        string
	Status          string
	SMTPCode        int
	Error           string
	CreatedAt       time.Time
	DeliveredAt     time.Time
	// Subject is stored at enqueue; rows predating the column have an empty value.
	Subject string
	// Kind defaults to OpWarmupSharedPlatform for rows predating the column.
	Kind string
	// SenderDID identifies our-domain senders; shared-platform callers leave it empty.
	SenderDID string
}

// OperatorWarmupDomainStat aggregates sends by recipient domain. LastSend is
// the latest enqueue time, regardless of delivery status.
type OperatorWarmupDomainStat struct {
	Domain   string
	Total    int64
	Sent     int64
	Bounced  int64
	LastSend time.Time
}

// migrateWarmupTables creates missing operator warming tables and indexes.
func (s *Store) migrateWarmupTables() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS warmup_seed_addresses (
			email      TEXT PRIMARY KEY,
			active     INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("create warmup_seed_addresses: %w", err)
	}

	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS operator_warmup_sends (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			message_id       TEXT NOT NULL UNIQUE,
			recipient        TEXT NOT NULL,
			recipient_domain TEXT NOT NULL,
			sender_domain    TEXT NOT NULL,
			from_addr        TEXT NOT NULL,
			status           TEXT NOT NULL DEFAULT 'queued',
			smtp_code        INTEGER NOT NULL DEFAULT 0,
			error            TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			delivered_at     TEXT NOT NULL DEFAULT '',
			subject          TEXT NOT NULL DEFAULT '',
			kind             TEXT NOT NULL DEFAULT 'shared_platform',
			sender_did       TEXT NOT NULL DEFAULT ''
		)
	`); err != nil {
		return fmt.Errorf("create operator_warmup_sends: %w", err)
	}

	// Add missing columns before creating indexes that reference them.
	// Existing tables may lack kind; indexing it first would prevent store startup.
	if err := s.migrateWarmupSendColumns(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_operator_warmup_sends_created_at ON operator_warmup_sends(created_at DESC)`); err != nil {
		return fmt.Errorf("create operator_warmup_sends created_at index: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_operator_warmup_sends_status ON operator_warmup_sends(status)`); err != nil {
		return fmt.Errorf("create operator_warmup_sends status index: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_operator_warmup_sends_message_id ON operator_warmup_sends(message_id)`); err != nil {
		return fmt.Errorf("create operator_warmup_sends message_id index: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_operator_warmup_sends_kind ON operator_warmup_sends(kind)`); err != nil {
		return fmt.Errorf("create operator_warmup_sends kind index: %w", err)
	}

	return nil
}

// migrateWarmupSendColumns adds missing subject, kind, and sender_did columns.
// Existing rows receive the schema defaults: empty subject and DID, shared kind.
func (s *Store) migrateWarmupSendColumns() error {
	type col struct{ name, sql string }
	wanted := []col{
		{"subject", `ALTER TABLE operator_warmup_sends ADD COLUMN subject TEXT NOT NULL DEFAULT ''`},
		{"kind", `ALTER TABLE operator_warmup_sends ADD COLUMN kind TEXT NOT NULL DEFAULT 'shared_platform'`},
		{"sender_did", `ALTER TABLE operator_warmup_sends ADD COLUMN sender_did TEXT NOT NULL DEFAULT ''`},
	}
	for _, c := range wanted {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('operator_warmup_sends') WHERE name = ?`, c.name).Scan(&n); err != nil {
			return fmt.Errorf("check operator_warmup_sends.%s: %w", c.name, err)
		}
		if n == 0 {
			if _, err := s.db.Exec(c.sql); err != nil {
				return fmt.Errorf("add operator_warmup_sends.%s: %w", c.name, err)
			}
		}
	}
	return nil
}

// BootstrapWarmupSeeds copies environment seeds only when the entire table is
// empty. The complete seed set commits together so failed startup can retry.
func (s *Store) BootstrapWarmupSeeds(ctx context.Context, envSeeds []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin warmup seed bootstrap: %w", err)
	}
	defer tx.Rollback()
	// Reserve the writer before reading so concurrent starts cannot mix seed sets.
	if _, err := tx.ExecContext(ctx, `UPDATE warmup_seed_addresses SET active = active WHERE 0`); err != nil {
		return fmt.Errorf("reserve warmup seed bootstrap: %w", err)
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM warmup_seed_addresses`).Scan(&count); err != nil {
		return fmt.Errorf("count warmup_seed_addresses: %w", err)
	}
	if count > 0 {
		return nil
	}

	now := time.Now().UTC()
	for _, email := range envSeeds {
		email = strings.TrimSpace(email)
		if email == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO warmup_seed_addresses (email, active, created_at, updated_at) VALUES (?, 1, ?, ?)`,
			email, formatTime(now), formatTime(now),
		); err != nil {
			return fmt.Errorf("bootstrap seed %q: %w", email, err)
		}
	}
	return tx.Commit()
}

// ListWarmupSeeds returns active and inactive addresses, oldest first.
func (s *Store) ListWarmupSeeds(ctx context.Context) ([]WarmupSeed, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT email, active, created_at, updated_at FROM warmup_seed_addresses ORDER BY created_at ASC, email ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("query warmup_seed_addresses: %w", err)
	}
	defer rows.Close()

	var out []WarmupSeed
	for rows.Next() {
		var seed WarmupSeed
		var active int
		var createdAt, updatedAt string
		if err := rows.Scan(&seed.Email, &active, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("scan warmup_seed_addresses: %w", err)
		}
		seed.Active = active == 1
		seed.CreatedAt = parseTime(createdAt)
		seed.UpdatedAt = parseTime(updatedAt)
		out = append(out, seed)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter warmup_seed_addresses: %w", err)
	}
	return out, nil
}

// ListActiveWarmupSeeds returns active addresses for the sender, oldest first.
func (s *Store) ListActiveWarmupSeeds(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT email FROM warmup_seed_addresses WHERE active = 1 ORDER BY created_at ASC, email ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("query active warmup_seed_addresses: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, fmt.Errorf("scan active warmup_seed_addresses: %w", err)
		}
		out = append(out, email)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter active warmup_seed_addresses: %w", err)
	}
	return out, nil
}

// InsertWarmupSeed adds an active address; duplicates return an error.
func (s *Store) InsertWarmupSeed(ctx context.Context, email string) error {
	email = strings.TrimSpace(strings.ToLower(email))
	if email == "" {
		return fmt.Errorf("email required")
	}
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO warmup_seed_addresses (email, active, created_at, updated_at) VALUES (?, 1, ?, ?)`,
		email, formatTime(now), formatTime(now),
	); err != nil {
		return fmt.Errorf("insert warmup_seed_addresses: %w", err)
	}
	return nil
}

// UpdateWarmupSeedActive changes the active flag; missing addresses return an error.
func (s *Store) UpdateWarmupSeedActive(ctx context.Context, email string, active bool) error {
	email = strings.TrimSpace(strings.ToLower(email))
	res, err := s.db.ExecContext(ctx,
		`UPDATE warmup_seed_addresses SET active = ?, updated_at = ? WHERE email = ?`,
		boolToInt(active), formatTime(time.Now().UTC()), email,
	)
	if err != nil {
		return fmt.Errorf("update warmup_seed_addresses: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update warmup_seed_addresses rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no warmup_seed_addresses row for %q", email)
	}
	return nil
}

// DeleteWarmupSeed removes an address; missing addresses return an error.
func (s *Store) DeleteWarmupSeed(ctx context.Context, email string) error {
	email = strings.TrimSpace(strings.ToLower(email))
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM warmup_seed_addresses WHERE email = ?`, email,
	)
	if err != nil {
		return fmt.Errorf("delete warmup_seed_addresses: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete warmup_seed_addresses rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no warmup_seed_addresses row for %q", email)
	}
	return nil
}

// InsertOperatorWarmupSend records an operator send from an exactly allowlisted
// domain. Empty Kind defaults to shared_platform; the caller supplies SenderDID.
// Customer authentication tests belong in send_test_results and are rejected here.
func (s *Store) InsertOperatorWarmupSend(ctx context.Context, send *OperatorWarmupSend) (int64, error) {
	if send == nil {
		return 0, errors.New("insert operator_warmup_sends: nil send")
	}
	kind := send.Kind
	if kind == "" {
		kind = OpWarmupSharedPlatform
	}
	if kind == OpDomainAuthTest {
		return 0, ErrDomainAuthTestWarmupLedger
	}
	senderDomain := strings.ToLower(strings.TrimSpace(send.SenderDomain))
	if !s.isWarmupSenderDomain(senderDomain) {
		return 0, fmt.Errorf("%w: %q", ErrOperatorWarmupDomainNotOwned, send.SenderDomain)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO operator_warmup_sends (message_id, recipient, recipient_domain, sender_domain, from_addr, status, smtp_code, error, created_at, delivered_at, subject, kind, sender_did)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		send.MessageID, send.Recipient, send.RecipientDomain, senderDomain, send.FromAddr,
		send.Status, send.SMTPCode, send.Error, formatTime(send.CreatedAt), formatTime(send.DeliveredAt),
		send.Subject, kind, send.SenderDID,
	)
	if err != nil {
		return 0, fmt.Errorf("insert operator_warmup_sends: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("operator_warmup_sends last id: %w", err)
	}
	return id, nil
}

func (s *Store) isWarmupSenderDomain(domain string) bool {
	normalized := strings.ToLower(strings.TrimSpace(domain))
	for _, allowed := range s.operatorWarmupDomains {
		if normalized == allowed {
			return true
		}
	}
	return false
}

// UpdateOperatorWarmupSendStatus records a delivery result by Message-ID.
// A missing row returns an error.
func (s *Store) UpdateOperatorWarmupSendStatus(ctx context.Context, messageID, status string, smtpCode int, errStr string) error {
	deliveredAt := ""
	if status == OpWarmupSent {
		deliveredAt = formatTime(time.Now().UTC())
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE operator_warmup_sends SET status = ?, smtp_code = ?, error = ?, delivered_at = ? WHERE message_id = ?`,
		status, smtpCode, errStr, deliveredAt, messageID,
	)
	if err != nil {
		return fmt.Errorf("update operator_warmup_sends status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update operator_warmup_sends rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no operator_warmup_sends row for message_id %q", messageID)
	}
	return nil
}

// UpdateWarmupSendStatusByMessageIDBestEffort records a delivery result if a row
// exists. Regular member sends have no warming row, so missing IDs return nil;
// database errors still propagate.
func (s *Store) UpdateWarmupSendStatusByMessageIDBestEffort(ctx context.Context, messageID, status string, smtpCode int, errStr string) error {
	deliveredAt := ""
	if status == OpWarmupSent {
		deliveredAt = formatTime(time.Now().UTC())
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE operator_warmup_sends SET status = ?, smtp_code = ?, error = ?, delivered_at = ? WHERE message_id = ?`,
		status, smtpCode, errStr, deliveredAt, messageID,
	); err != nil {
		return fmt.Errorf("update operator_warmup_sends status (best-effort): %w", err)
	}
	return nil
}

// UpdateOperatorWarmupSendStatusByID records a delivery result by row ID.
// Operator warmup QueueEntry.ID values refer to these rows; missing IDs return an error.
func (s *Store) UpdateOperatorWarmupSendStatusByID(ctx context.Context, id int64, status string, smtpCode int, errStr string) error {
	deliveredAt := ""
	if status == OpWarmupSent {
		deliveredAt = formatTime(time.Now().UTC())
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE operator_warmup_sends SET status = ?, smtp_code = ?, error = ?, delivered_at = ? WHERE id = ?`,
		status, smtpCode, errStr, deliveredAt, id,
	)
	if err != nil {
		return fmt.Errorf("update operator_warmup_sends status by id: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update operator_warmup_sends rows affected by id: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no operator_warmup_sends row for id %d", id)
	}
	return nil
}

// ListOperatorWarmupSends returns recent allowlisted operator sends. A zero
// since omits the time filter; a non-positive limit defaults to 100.
func (s *Store) ListOperatorWarmupSends(ctx context.Context, limit int, since time.Time) ([]OperatorWarmupSend, error) {
	return s.ListOperatorWarmupSendsFiltered(ctx, limit, since, "", "")
}

// ListOperatorWarmupSendsFiltered applies status and kind filters before LIMIT
// so older bounces remain visible among newer successful sends. It excludes
// customer tests and non-allowlisted domains. Filter values are not validated here.
func (s *Store) ListOperatorWarmupSendsFiltered(ctx context.Context, limit int, since time.Time, status, kind string) ([]OperatorWarmupSend, error) {
	if limit <= 0 {
		limit = 100
	}
	where := make([]string, 0, 4)
	warmupClause, warmupArgs := s.warmupOnlyClause()
	args := append([]any(nil), warmupArgs...)
	where = append(where, warmupClause)
	if !since.IsZero() {
		where = append(where, "created_at >= ?")
		args = append(args, formatTime(since))
	}
	if status != "" {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if kind != "" {
		where = append(where, "kind = ?")
		args = append(args, kind)
	}
	query := `SELECT id, message_id, recipient, recipient_domain, sender_domain, from_addr, status, smtp_code, error, created_at, delivered_at, subject, kind, sender_did FROM operator_warmup_sends`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query filtered operator_warmup_sends: %w", err)
	}
	defer rows.Close()

	return scanOperatorWarmupSends(rows)
}

// CountOperatorWarmupSends returns total, sent, and bounced counts for
// sends created at or after `since`. Pass a zero Time for all-time.
func (s *Store) CountOperatorWarmupSends(ctx context.Context, since time.Time) (total, sent, bounced int64, err error) {
	warmupClause, warmupArgs := s.warmupOnlyClause()
	whereNoTime := "WHERE " + warmupClause
	whereAndTime := ""
	baseArgs := append([]any(nil), warmupArgs...)
	args := append([]any(nil), baseArgs...)
	if !since.IsZero() {
		whereNoTime += " AND created_at >= ?"
		whereAndTime = "AND created_at >= ?"
		args = append(args, formatTime(since))
	}

	if err := s.db.QueryRowContext(ctx,
		fmt.Sprintf("SELECT COUNT(*) FROM operator_warmup_sends %s", whereNoTime), args...,
	).Scan(&total); err != nil {
		return 0, 0, 0, fmt.Errorf("count operator_warmup_sends total: %w", err)
	}

	sentArgs := append([]any(nil), baseArgs...)
	sentArgs = append(sentArgs, OpWarmupSent)
	if !since.IsZero() {
		sentArgs = append(sentArgs, formatTime(since))
	}
	if err := s.db.QueryRowContext(ctx,
		fmt.Sprintf("SELECT COUNT(*) FROM operator_warmup_sends WHERE %s AND status = ? %s", warmupClause, whereAndTime), sentArgs...,
	).Scan(&sent); err != nil {
		return 0, 0, 0, fmt.Errorf("count operator_warmup_sends sent: %w", err)
	}

	bouncedArgs := append([]any(nil), baseArgs...)
	bouncedArgs = append(bouncedArgs, OpWarmupBounced)
	if !since.IsZero() {
		bouncedArgs = append(bouncedArgs, formatTime(since))
	}
	if err := s.db.QueryRowContext(ctx,
		fmt.Sprintf("SELECT COUNT(*) FROM operator_warmup_sends WHERE %s AND status = ? %s", warmupClause, whereAndTime), bouncedArgs...,
	).Scan(&bounced); err != nil {
		return 0, 0, 0, fmt.Errorf("count operator_warmup_sends bounced: %w", err)
	}

	return total, sent, bounced, nil
}

// CountOperatorWarmupSendsByDomain groups allowlisted sends by recipient domain.
// The window uses enqueue time; zero since selects all history. Results sort by
// total descending, then domain ascending; domains without sends are absent.
func (s *Store) CountOperatorWarmupSendsByDomain(ctx context.Context, since time.Time) ([]OperatorWarmupDomainStat, error) {
	warmupClause, warmupArgs := s.warmupOnlyClause()
	query := `SELECT recipient_domain, COUNT(*) AS total,
			SUM(CASE WHEN status = ? THEN 1 ELSE 0 END) AS sent,
			SUM(CASE WHEN status = ? THEN 1 ELSE 0 END) AS bounced,
			MAX(created_at) AS last_send
		  FROM operator_warmup_sends WHERE ` + warmupClause
	args := []any{OpWarmupSent, OpWarmupBounced}
	args = append(args, warmupArgs...)
	if !since.IsZero() {
		query += " AND created_at >= ?"
		args = append(args, formatTime(since))
	}
	query += " GROUP BY recipient_domain ORDER BY total DESC, recipient_domain ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query operator_warmup_sends by domain: %w", err)
	}
	defer rows.Close()

	var out []OperatorWarmupDomainStat
	for rows.Next() {
		var stat OperatorWarmupDomainStat
		var lastSend string
		var bounced int64
		if err := rows.Scan(&stat.Domain, &stat.Total, &stat.Sent, &bounced, &lastSend); err != nil {
			return nil, fmt.Errorf("scan operator_warmup_sends by domain: %w", err)
		}
		stat.Bounced = bounced
		stat.LastSend = parseTime(lastSend)
		out = append(out, stat)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter operator_warmup_sends by domain: %w", err)
	}
	return out, nil
}

// WarmupSeedFrequency is one seed address's send volume over a window.
type WarmupSeedFrequency struct {
	Recipient string
	Total     int64
	LastSend  time.Time
}

// CountWarmupSendsBySeed groups allowlisted sends by recipient address using
// enqueue time. Results sort by total descending, then address ascending.
// A zero since selects all history; recipients without sends are absent.
func (s *Store) CountWarmupSendsBySeed(ctx context.Context, since time.Time) ([]WarmupSeedFrequency, error) {
	warmupClause, warmupArgs := s.warmupOnlyClause()
	query := `SELECT recipient, COUNT(*) AS total, MAX(created_at) AS last_send
		      FROM operator_warmup_sends WHERE ` + warmupClause
	args := append([]any(nil), warmupArgs...)
	if !since.IsZero() {
		query += " AND created_at >= ?"
		args = append(args, formatTime(since))
	}
	query += " GROUP BY recipient ORDER BY total DESC, recipient ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query operator_warmup_sends by seed: %w", err)
	}
	defer rows.Close()

	var out []WarmupSeedFrequency
	for rows.Next() {
		var f WarmupSeedFrequency
		var lastSend string
		if err := rows.Scan(&f.Recipient, &f.Total, &lastSend); err != nil {
			return nil, fmt.Errorf("scan operator_warmup_sends by seed: %w", err)
		}
		f.LastSend = parseTime(lastSend)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter operator_warmup_sends by seed: %w", err)
	}
	return out, nil
}

// WarmupIdentityCount is the send volume for one warming kind.
type WarmupIdentityCount struct {
	Kind  string
	Total int64
}

// CountWarmupSendsByKind groups allowlisted sends by kind using enqueue time.
// Zero since selects all history. Kinds without sends are absent; results sort by kind.
func (s *Store) CountWarmupSendsByKind(ctx context.Context, since time.Time) ([]WarmupIdentityCount, error) {
	warmupClause, warmupArgs := s.warmupOnlyClause()
	query := `SELECT kind, COUNT(*) AS total FROM operator_warmup_sends WHERE ` + warmupClause
	args := append([]any(nil), warmupArgs...)
	if !since.IsZero() {
		query += " AND created_at >= ?"
		args = append(args, formatTime(since))
	}
	query += " GROUP BY kind ORDER BY kind ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query operator_warmup_sends by kind: %w", err)
	}
	defer rows.Close()

	var out []WarmupIdentityCount
	for rows.Next() {
		var c WarmupIdentityCount
		if err := rows.Scan(&c.Kind, &c.Total); err != nil {
			return nil, fmt.Errorf("scan operator_warmup_sends by kind: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter operator_warmup_sends by kind: %w", err)
	}
	return out, nil
}

// WarmupOurDomainRow is a sender DID and domain with lifetime warming counts.
type WarmupOurDomainRow struct {
	SenderDID string
	Domain    string
	Total     int64
	Sent      int64
	Bounced   int64
	LastSend  time.Time
}

// ListWarmupOurDomains groups allowlisted our_domain sends by sender DID and
// domain, newest enqueue time first. It reads historical sends without joining
// current enrollment; domains without sends are absent.
func (s *Store) ListWarmupOurDomains(ctx context.Context) ([]WarmupOurDomainRow, error) {
	warmupClause, warmupArgs := s.warmupOnlyClause()
	rows, err := s.db.QueryContext(ctx,
		`SELECT sender_did, sender_domain, COUNT(*) AS total,
				SUM(CASE WHEN status = ? THEN 1 ELSE 0 END) AS sent,
				SUM(CASE WHEN status = ? THEN 1 ELSE 0 END) AS bounced,
				MAX(created_at) AS last_send
			   FROM operator_warmup_sends
		  WHERE `+warmupClause+` AND kind = ?
		  GROUP BY sender_did, sender_domain
		  ORDER BY last_send DESC, sender_domain ASC`,
		append([]any{OpWarmupSent, OpWarmupBounced}, append(warmupArgs, OpWarmupOurDomain)...)...,
	)
	if err != nil {
		return nil, fmt.Errorf("query our_domain warmup sends: %w", err)
	}
	defer rows.Close()

	var out []WarmupOurDomainRow
	for rows.Next() {
		var r WarmupOurDomainRow
		var lastSend string
		var bounced int64
		if err := rows.Scan(&r.SenderDID, &r.Domain, &r.Total, &r.Sent, &bounced, &lastSend); err != nil {
			return nil, fmt.Errorf("scan our_domain warmup sends: %w", err)
		}
		r.Bounced = bounced
		r.LastSend = parseTime(lastSend)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter our_domain warmup sends: %w", err)
	}
	return out, nil
}

func scanOperatorWarmupSends(rows *sql.Rows) ([]OperatorWarmupSend, error) {
	var out []OperatorWarmupSend
	for rows.Next() {
		var send OperatorWarmupSend
		var smtpCode int
		var createdAt, deliveredAt string
		if err := rows.Scan(
			&send.ID, &send.MessageID, &send.Recipient, &send.RecipientDomain,
			&send.SenderDomain, &send.FromAddr, &send.Status, &smtpCode, &send.Error,
			&createdAt, &deliveredAt, &send.Subject, &send.Kind, &send.SenderDID,
		); err != nil {
			return nil, fmt.Errorf("scan operator_warmup_sends: %w", err)
		}
		send.SMTPCode = smtpCode
		send.CreatedAt = parseTime(createdAt)
		send.DeliveredAt = parseTime(deliveredAt)
		if send.Kind == "" {
			send.Kind = OpWarmupSharedPlatform
		}
		out = append(out, send)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter operator_warmup_sends: %w", err)
	}
	return out, nil
}

// MarkOperatorWarmupDeliveryUnknown never replaces a known receiver result.
func (s *Store) MarkOperatorWarmupDeliveryUnknown(ctx context.Context, id int64, recipient string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE operator_warmup_sends SET status = ?, smtp_code = 0, delivered_at = '' WHERE id = ? AND recipient = ? AND status IN (?, ?, ?)`, OpWarmupDeliveryUnknown, id, recipient, OpWarmupQueued, OpWarmupDeferred, OpWarmupDeliveryUnknown)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}
