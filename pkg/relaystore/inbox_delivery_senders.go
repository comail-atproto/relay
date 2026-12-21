// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"time"
)

var deliverySenderTables = append([]memberChild{{"messages", "member_did"}, {"feedback_events", "member_did"}}, sentinelSenderTables...)

var ErrInboxSenderSuspended = errors.New("hosted Inbox sender suspended")

func (s *Store) InboxDeliverySendersEnabled() bool { return s.inboxSendersEnabled.Load() }

// EnableInboxDeliverySenders moves only delivery history and reputation under a
// common sender identity. Account credentials, domain ownership and grants still
// require a member. Call during the reviewed storage transition, before serving.
func (s *Store) EnableInboxDeliverySenders(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// SQLite's documented table-rebuild procedure needs a private connection.
	// Restore its connection settings before returning it to the pool.
	defer func() {
		if _, err := conn.ExecContext(context.Background(), "PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON"); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, enabled, err := readSchemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if enabled {
		if err := tx.Commit(); err != nil {
			return err
		}
		s.inboxSendersEnabled.Store(true)
		return nil
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE delivery_senders(did TEXT PRIMARY KEY NOT NULL, inbox_first_seen TEXT NOT NULL DEFAULT '', inbox_suspended TEXT NOT NULL DEFAULT '');`); err != nil {
		return err
	}
	for _, table := range deliverySenderTables {
		if err := reparentDeliveryTable(ctx, tx, table.table); err != nil {
			return fmt.Errorf("move %s to delivery senders: %w", table.table, err)
		}
	}
	check, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	broken := check.Next()
	if err := check.Close(); err != nil {
		return err
	}
	if err := check.Err(); err != nil {
		return err
	}
	if broken {
		return fmt.Errorf("delivery migration failed foreign key check")
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO schema_version(version,description,applied_at) VALUES(?,?,?)", InboxDeliverySchemaVersion, "Inbox delivery senders", formatTime(time.Now().UTC())); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.inboxSendersEnabled.Store(true)
	return nil
}

// Table names come only from the maintained delivery table list. Keep the
// exact deployed columns, indexes, triggers and last issued AUTOINCREMENT ID.
func reparentDeliveryTable(ctx context.Context, tx *sql.Tx, table string) error {
	var ddl string
	if err := tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE name=? AND type='table'", table).Scan(&ddl); err != nil {
		return err
	}
	end := strings.LastIndexByte(ddl, ')')
	if end == -1 || strings.Contains(ddl, "REFERENCES members(did)") {
		return errors.New("unexpected delivery table definition")
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO delivery_senders(did) SELECT member_did FROM "+table); err != nil {
		return err
	}
	ddl = ddl[:end] + ", FOREIGN KEY(member_did) REFERENCES delivery_senders(did)" + ddl[end:]
	rows, err := tx.QueryContext(ctx, "SELECT sql FROM sqlite_schema WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY rowid", table)
	if err != nil {
		return err
	}
	var objects []string
	for rows.Next() {
		var stmt string
		if err := rows.Scan(&stmt); err != nil {
			rows.Close()
			return err
		}
		objects = append(objects, stmt)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var sequence int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq),0) FROM sqlite_sequence WHERE name=?", table).Scan(&sequence); err != nil {
		return err
	}
	old := "before_inbox_" + table
	if _, err := tx.ExecContext(ctx, "ALTER TABLE "+table+" RENAME TO "+old); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO "+table+" SELECT * FROM "+old); err != nil {
		return err
	}
	var complete bool
	if err := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM "+table+")=(SELECT count(*) FROM "+old+")").Scan(&complete); err != nil {
		return err
	}
	if !complete {
		return errors.New("delivery row count changed")
	}
	if _, err := tx.ExecContext(ctx, "DROP TABLE "+old); err != nil {
		return err
	}
	for _, stmt := range objects {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if sequence > 0 {
		if _, err := tx.ExecContext(ctx, "INSERT INTO sqlite_sequence(name,seq) SELECT ?,? WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name=?)", table, sequence, table); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sqlite_sequence SET seq=max(seq,?) WHERE name=?", sequence, table); err != nil {
			return err
		}
	}
	return nil
}

// A delivery write can use a member or a mailbox already registered by Inbox.
func (s *Store) checkDeliverySender(ctx context.Context, tx *sql.Tx, did string) error {
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	_, err := s.readAccountMemberStatus(ctx, s.accountsDB, did)
	if !s.InboxDeliverySendersEnabled() {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return checkRegisteredInboxSender(ctx, tx, did)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO delivery_senders(did) VALUES(?) ON CONFLICT DO NOTHING", did)
	return err
}

func checkRegisteredInboxSender(ctx context.Context, tx *sql.Tx, did string) error {
	var registered int
	return tx.QueryRowContext(ctx, "SELECT 1 FROM delivery_senders WHERE did=? AND inbox_first_seen<>''", did).Scan(&registered)
}

// Avoid upgrading a stale SQLite read snapshot to a write transaction.
func lockDeliverySenderWrite(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "UPDATE messages SET id=id WHERE 0")
	return err
}

// InboxDeliverySender registers the authenticated mailbox for delivery only.
// No Relay membership, credentials, domain or plan is created.
func (s *Store) InboxDeliverySender(ctx context.Context, did string) (time.Time, error) {
	var first, suspended string
	err := s.db.QueryRowContext(ctx, `INSERT INTO delivery_senders(did,inbox_first_seen) VALUES(?,?)
	 ON CONFLICT(did) DO UPDATE SET inbox_first_seen=CASE WHEN inbox_first_seen='' THEN excluded.inbox_first_seen ELSE inbox_first_seen END
	 RETURNING inbox_first_seen,inbox_suspended`, did, formatTime(time.Now().UTC())).Scan(&first, &suspended)
	if err != nil {
		return time.Time{}, err
	}
	if suspended != "" {
		return time.Time{}, ErrInboxSenderSuspended
	}
	return parseTime(first), nil
}

// CheckInboxDeliverySender is read-only, including readiness checks for a new mailbox.
func (s *Store) CheckInboxDeliverySender(ctx context.Context, did string) error {
	var suspended bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_senders WHERE did=? AND inbox_suspended<>'')
		OR EXISTS(SELECT 1 FROM member_mail_holds WHERE member_did=?)`, did, did).Scan(&suspended)
	if err != nil {
		return err
	}
	if suspended {
		return ErrInboxSenderSuspended
	}
	return nil
}

// InboxDeliverySenderAge supplies the same age input to warming and abuse checks.
func (s *Store) InboxDeliverySenderAge(ctx context.Context, did string) (time.Time, error) {
	if !s.inboxSendersEnabled.Load() {
		return time.Time{}, sql.ErrNoRows
	}
	var first string
	if err := s.db.QueryRowContext(ctx, "SELECT inbox_first_seen FROM delivery_senders WHERE did=? AND inbox_first_seen<>''", did).Scan(&first); err != nil {
		return time.Time{}, err
	}
	return parseTime(first), nil
}

// ListInboxDeliverySenders lets the signed bounce handler resolve mailbox DIDs after a restart.
func (s *Store) ListInboxDeliverySenders(ctx context.Context) ([]string, error) {
	if !s.inboxSendersEnabled.Load() {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, "SELECT did FROM delivery_senders WHERE inbox_first_seen<>''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var senders []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, err
		}
		senders = append(senders, did)
	}
	return senders, rows.Err()
}

// Delete hosted routing and quota records when the operator or the user's erasure
// request removes a sender. Run after foreign-key children are gone.
func deleteInboxDeliverySender(ctx context.Context, tx *sql.Tx, did string) error {
	if did != "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM inbox_sending_pauses WHERE actor_did=?", did); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM rate_counters WHERE member_did=?", InboxRateCounterKey(did)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pds_submission_accounting WHERE member_did=?", did); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pds_local_delivery_targets WHERE member_did=?", did); err != nil {
		return err
	}
	var enabled bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM schema_version WHERE version=?)", InboxDeliverySchemaVersion).Scan(&enabled); err != nil {
		return err
	}
	if enabled {
		_, err := tx.ExecContext(ctx, "DELETE FROM delivery_senders WHERE did=?", did)
		return err
	}
	return nil
}
