// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Run named data migrations after structural schema changes. Each pass checks
// CountAffected against its cap, runs Apply inside a transaction, and records
// successful completion by name. A zero-row pass is also recorded.
//
// ATMOS_SKIP_DATA_MIGRATIONS and ATMOS_SKIP_<NAME> defer ordinary migrations.
// ATMOS_DATA_MIGRATION_DRY_RUN runs ordinary migrations but rolls back their SQL
// changes and leaves them unrecorded. RequiredAtStartup migrations ignore these
// controls because the current binary needs their compatibility changes.
//
// The runner does not create backups. Each migration supplies its row audit;
// audit logs remain visible even when the transaction rolls back.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"
	"time"
)

// DefaultMigrationRowCap is the default ceiling for CountAffected before Apply runs.
const DefaultMigrationRowCap = 1000

// AuditLogger records row mutations in logs and the applied migration's notes.
type AuditLogger interface {
	// Row records an affected member DID or another row identity, an action,
	// and a short detail. Never include raw secrets in detail.
	Row(did, action, detail string)
}

// DataMigration defines a named pass whose successful completion is recorded once.
type DataMigration struct {
	// Name is the unique ledger key. Use an ISO date and a kebab-case slug.
	// Execution follows registry order, not name sorting.
	Name string

	// Description explains the migration's purpose to operators.
	Description string

	// CountCap overrides DefaultMigrationRowCap; zero selects the default.
	CountCap int

	// RequiredAtStartup ignores skip flags and dry-run mode for changes needed
	// by the current binary. Row caps, transactions, audits, and recording still apply.
	RequiredAtStartup bool

	// Gate is checked before the ledger lookup. False skips without recording,
	// so a later run with the gate open can apply the migration. Nil means open.
	Gate func() bool

	// CountAffected estimates rows Apply will touch. It must be cheap and
	// idempotent; the runner uses it for the cap check, including during dry-run.
	CountAffected func(ctx context.Context, s *Store, tx *sql.Tx) (int, error)

	// Apply mutates through the supplied transaction and returns the affected
	// row count. Audit each mutation before executing it, without logging secrets.
	Apply func(ctx context.Context, s *Store, tx *sql.Tx, audit AuditLogger) (int, error)
}

// captureAuditLogger sends rows to logs and summarizes identities and actions for notes.
type captureAuditLogger struct {
	migration string
	rows      []auditRow
}

type auditRow struct {
	did, action, detail string
}

func (a *captureAuditLogger) Row(did, action, detail string) {
	a.rows = append(a.rows, auditRow{did: did, action: action, detail: detail})
	log.Printf("data-migration[%s].row: did=%s action=%s detail=%s", a.migration, did, action, detail)
}

func (a *captureAuditLogger) summary() string {
	if len(a.rows) == 0 {
		return "no rows"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d rows: ", len(a.rows))
	const inlineLimit = 5
	for i, r := range a.rows {
		if i >= inlineLimit {
			fmt.Fprintf(&b, "(+%d more)", len(a.rows)-inlineLimit)
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s/%s", r.did, r.action)
	}
	return b.String()
}

// ensureDataMigrationsTable creates the ledger when absent.
func (s *Store) ensureDataMigrationsTable() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS data_migrations (
			name TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL,
			affected_rows INTEGER NOT NULL DEFAULT 0,
			notes TEXT NOT NULL DEFAULT ''
		)
	`)
	if err != nil {
		return fmt.Errorf("relaystore: create data_migrations: %w", err)
	}
	return nil
}

// envFlagSet accepts "1" or "true", ignoring case and surrounding whitespace.
func envFlagSet(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true"
}

// perMigrationSkipEnv uppercases the name and replaces hyphens and dots
// with underscores, prefixed by ATMOS_SKIP_.
func perMigrationSkipEnv(name string) string {
	upper := strings.ToUpper(name)
	upper = strings.NewReplacer("-", "_", ".", "_").Replace(upper)
	return "ATMOS_SKIP_" + upper
}

// RunDataMigration checks skip controls, the gate, and the applied ledger before
// counting rows. Errors roll back SQL changes and leave the migration unrecorded.
// An ordinary dry-run executes Apply for nonzero counts, then rolls back.
func (s *Store) RunDataMigration(ctx context.Context, m DataMigration) error {
	if m.Name == "" {
		return errors.New("relaystore: DataMigration.Name required")
	}
	if m.CountAffected == nil || m.Apply == nil {
		return fmt.Errorf("relaystore: DataMigration[%s]: CountAffected and Apply both required", m.Name)
	}

	// Required compatibility changes must run even when ordinary migrations are deferred.
	if !m.RequiredAtStartup && envFlagSet("ATMOS_SKIP_DATA_MIGRATIONS") {
		log.Printf("data-migration[%s]: skipped (ATMOS_SKIP_DATA_MIGRATIONS set)", m.Name)
		return nil
	}
	if perEnv := perMigrationSkipEnv(m.Name); !m.RequiredAtStartup && envFlagSet(perEnv) {
		log.Printf("data-migration[%s]: skipped (%s set)", m.Name, perEnv)
		return nil
	}
	// A closed gate leaves no ledger record, allowing a later run to apply the migration.
	if m.Gate != nil && !m.Gate() {
		log.Printf("data-migration[%s]: skipped (feature gate closed)", m.Name)
		return nil
	}

	var applied int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, m.Name,
	).Scan(&applied); err != nil {
		return fmt.Errorf("relaystore: data_migrations lookup [%s]: %w", m.Name, err)
	}
	if applied > 0 {
		return nil
	}

	dryRun := envFlagSet("ATMOS_DATA_MIGRATION_DRY_RUN") && !m.RequiredAtStartup
	if m.RequiredAtStartup && (envFlagSet("ATMOS_SKIP_DATA_MIGRATIONS") ||
		envFlagSet(perMigrationSkipEnv(m.Name)) || envFlagSet("ATMOS_DATA_MIGRATION_DRY_RUN")) {
		log.Printf("data-migration[%s]: required compatibility cutover; skip/dry-run controls do not apply", m.Name)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("data-migration[%s]: begin: %w", m.Name, err)
	}
	defer func() { _ = tx.Rollback() }()

	count, err := m.CountAffected(ctx, s, tx)
	if err != nil {
		return fmt.Errorf("data-migration[%s]: count: %w", m.Name, err)
	}
	cap := m.CountCap
	if cap == 0 {
		cap = DefaultMigrationRowCap
	}
	log.Printf("data-migration[%s]: %d row(s) eligible (cap=%d, dry_run=%v)",
		m.Name, count, cap, dryRun)
	if count > cap {
		return fmt.Errorf("data-migration[%s]: would affect %d rows (cap=%d). Set CountCap explicitly in the DataMigration value or audit the targets first",
			m.Name, count, cap)
	}

	// Record a zero-row pass unless this is an ordinary dry-run.
	if count == 0 {
		if dryRun {
			log.Printf("data-migration[%s]: dry-run: nothing to migrate; not recording", m.Name)
			return tx.Rollback()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO data_migrations (name, applied_at, affected_rows, notes) VALUES (?, ?, 0, ?)`,
			m.Name, formatTime(time.Now().UTC()), "no rows to migrate at run time",
		); err != nil {
			return fmt.Errorf("data-migration[%s]: record empty: %w", m.Name, err)
		}
		return tx.Commit()
	}

	audit := &captureAuditLogger{migration: m.Name}
	affected, err := m.Apply(ctx, s, tx, audit)
	if err != nil {
		return fmt.Errorf("data-migration[%s]: apply: %w", m.Name, err)
	}
	if affected != count {
		log.Printf("data-migration[%s]: WARN — count predicted %d, Apply reports %d",
			m.Name, count, affected)
	}

	if dryRun {
		log.Printf("data-migration[%s]: dry-run: %d rows would migrate; rolling back", m.Name, affected)
		return tx.Rollback()
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO data_migrations (name, applied_at, affected_rows, notes) VALUES (?, ?, ?, ?)`,
		m.Name, formatTime(time.Now().UTC()), affected, audit.summary(),
	); err != nil {
		return fmt.Errorf("data-migration[%s]: record: %w", m.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("data-migration[%s]: commit: %w", m.Name, err)
	}
	log.Printf("data-migration[%s]: completed — %d rows migrated", m.Name, affected)
	return nil
}

// Migrations for Relay-owned data, in dependency order.
var registeredDataMigrations = []DataMigration{
	PIIAtRestEncrypt,
	DMARCReportBackfill,
	WebhookSecretEncrypt,
	InboundWebhooksSchema,
	SentinelActiveWindowBaselines,
	HostedDeliveryPrivacy,
	HostedMemberDeliveryPrivacy,
	LegacyWebhookWildcardDeliveryScope,
}

// RunPendingDataMigrations follows declaration order after structural migrations.
// It stops on failure except for Sentinel baseline recovery, whose readiness guard
// can keep detection disabled while mail service starts.
func (s *Store) RunPendingDataMigrations(ctx context.Context) error {
	if err := s.ensureDataMigrationsTable(); err != nil {
		return err
	}
	for _, m := range registeredDataMigrations {
		if err := s.RunDataMigration(ctx, m); err != nil {
			if m.Name == SentinelActiveWindowBaselines.Name {
				// Keep this exception limited to the subsystem with a readiness guard.
				slog.Error("sentinel.baseline_recovery_failed", "err", err)
				continue
			}
			return err
		}
	}
	return nil
}

// allDataMigrationsApplied requires a ledger record for every registered name.
// Skipped and gated migrations keep the completed-schema fast path disabled.
func (s *Store) allDataMigrationsApplied() (bool, error) {
	if err := s.ensureDataMigrationsTable(); err != nil {
		return false, err
	}
	if len(registeredDataMigrations) == 0 {
		return true, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(registeredDataMigrations)), ",")
	args := make([]any, 0, len(registeredDataMigrations))
	for _, migration := range registeredDataMigrations {
		args = append(args, migration.Name)
	}
	var applied int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM data_migrations WHERE name IN (`+placeholders+`)`,
		args...,
	).Scan(&applied); err != nil {
		return false, fmt.Errorf("check registered data-migration completion: %w", err)
	}
	return applied == len(registeredDataMigrations), nil
}
