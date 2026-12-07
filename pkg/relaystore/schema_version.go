// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CurrentSchemaVersion is the structural version recorded on normal startup.
// The store records it after structural migration and before data migrations,
// so an older binary refuses the database even if a data migration later fails.
// Optional format activation has a separate floor and must not advance this version.
//
// Version history:
// v1: multi-domain storage, messages, rate counters, suppressions, attestation,
// fingerprints, relay events, and bypass audit.
// v2: account email verification and domainless email_unverified/no_domain states.
// v3: Sentinel sender profiles, fingerprints, recipient attempts, alerts, and overrides.
// v4: Sentinel recipient-domain entropy counters, hourly EMA volume baselines,
// and clean_windows for tier reduction.
// v5: member-owned outbound webhook endpoints with HMAC signing and event filters,
// plus a persistent delivery queue with backoff and dead letters.
// v6: Sentinel Matrix alert delivery status, errors, and retry counts (up to three attempts).
// v7: persistent seed addresses and operator warming sends for dashboard management.
// v8: device enrollment with hashed authorization codes and an optional server-bound
// prior-credential replacement ID.
// v9: active device bindings with non-secret enrollment, service, rotation,
// and public DPoP-key metadata.
// v10: unattended device rotation with an AES-GCM-encrypted, request-bound replay
// response retained until acknowledgment and retirement of the prior credential.
// v11: optional inbox signup support amount and its answered-at time.
// v12: separately audited enterprise sender classification; standard is the default.
// v13: explicit all-event webhook subscriptions; legacy wildcard rows keep their
// delivery-only meaning. The rollback boundary prevents older binaries from
// creating ambiguous wildcard rows after the cutover.
// v14: provider delivery holds with incident history, probes, and prevention counters.
// v15: optional domain hourly/daily ceilings; zero inherits the account ceiling.
// v16: Sentinel learns from active windows only. Required recovery restarts legacy
// learning; the rollback boundary prevents older binaries from decaying the
// new model during idle windows.
// v17: row-bound private-field envelopes. Older binaries must refuse the
// database, including after reverse format conversion.
// v18: Inbox delivery senders.
// v19: Relay-owned mail holds replace bounce and Sentinel account suspensions.
// v20: Relay owns signing keys, warming, domain pauses, and mail usage.
// v21: Account and Relay tables no longer share foreign keys.
// v22: Signup and delivery counters have separate tables.
// v23: Relay stores Accounts handoff receipts and domain ownership IDs.
// v24: Relay drops its local copies of Accounts tables.
// v25: hosted Inbox delivery addresses and Message-IDs use keyed lookups.
const CurrentSchemaVersion = 25

// v23 follows the required mail-state backfills. The v21 foreign-key marker
// can exist even when one of those backfills has yet to finish.
const minimumUpgradeSchemaVersion = 23

// BoundPIISchemaVersion is activated by the first successful bound apply,
// including explicit activation of an empty database.
const BoundPIISchemaVersion = 17

// InboxDeliverySchemaVersion prevents old readers from losing bounce attribution for Inbox senders.
const InboxDeliverySchemaVersion = 18

// InboxSigningSchemaVersion is activated with the first stored Inbox claim.
// Older cleanup writers cannot preserve shared signing keys.
const InboxSigningSchemaVersion = 26
const maximumSupportedSchemaVersion = InboxSigningSchemaVersion

// ErrSchemaTooNew rejects a database written by a newer binary, preventing
// older code from changing data whose schema or meaning it does not understand.
var ErrSchemaTooNew = errors.New("database schema version is newer than this binary supports — refusing to start")

// EnsureSchemaVersion creates the version ledger, caches whether Inbox delivery
// senders are enabled, and returns the highest recorded version (zero when empty).
// It returns a wrapped ErrSchemaTooNew for an unsupported version.
func (s *Store) EnsureSchemaVersion() (dbVersion int, err error) {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_version (
			version       INTEGER PRIMARY KEY,
			description   TEXT NOT NULL DEFAULT '',
			applied_at    TEXT NOT NULL,
			binary_marker TEXT NOT NULL DEFAULT ''
		)
	`); err != nil {
		return 0, fmt.Errorf("create schema_version: %w", err)
	}

	version, inboxEnabled, err := readSchemaVersion(context.Background(), s.db)
	s.inboxSendersEnabled.Store(inboxEnabled)
	return version, err
}

// readSchemaVersion checks the version ledger and the delivery_senders table
// in one query so callers—including the offline private-field migration that
// opens SQLite without starting Relay—reject an inconsistent Inbox delivery schema.
func readSchemaVersion(ctx context.Context, db rowQuerier) (int, bool, error) {
	var version int
	var hasSenders, marked bool
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='delivery_senders'),
		EXISTS(SELECT 1 FROM schema_version WHERE version=?) FROM schema_version`, InboxDeliverySchemaVersion).Scan(&version, &hasSenders, &marked)
	if err != nil {
		return 0, false, fmt.Errorf("read schema version: %w", err)
	}
	if version > maximumSupportedSchemaVersion {
		return version, false, fmt.Errorf("%w (db=%d, binary=%d)", ErrSchemaTooNew, version, maximumSupportedSchemaVersion)
	}
	if marked != hasSenders {
		return version, false, errors.New("inconsistent Inbox delivery schema")
	}
	return version, marked, nil
}

// RecordSchemaVersion inserts the current version once, preserving its first
// timestamp, description, and marker on later calls.
func (s *Store) RecordSchemaVersion(description, binaryMarker string) error {
	return recordSchemaVersion(s.db, CurrentSchemaVersion, description, binaryMarker)
}

func recordSchemaVersion(db interface {
	Exec(string, ...any) (sql.Result, error)
}, version int, description, binaryMarker string) error {
	_, err := db.Exec(
		`INSERT OR IGNORE INTO schema_version (version, description, applied_at, binary_marker)
		 VALUES (?, ?, ?, ?)`,
		version,
		description,
		time.Now().UTC().Format(time.RFC3339),
		binaryMarker,
	)
	if err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	return nil
}

// schemaMigrationCompleteMarker combines the schema version and ordered migration
// names. Adding or reordering a migration invalidates an older completion marker.
func schemaMigrationCompleteMarker() string {
	names := make([]string, 0, len(registeredDataMigrations))
	for _, migration := range registeredDataMigrations {
		names = append(names, migration.Name)
	}
	digest := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return fmt.Sprintf("complete-v%d-%x", CurrentSchemaVersion, digest[:8])
}

// schemaMigrationComplete requires the structural version, its completion marker,
// and every registered migration's ledger record. Older databases run the full
// idempotent migration path before using this fast path.
func (s *Store) schemaMigrationComplete(dbVersion int) (bool, error) {
	if dbVersion != CurrentSchemaVersion {
		return false, nil
	}
	var marker string
	if err := s.db.QueryRow(
		`SELECT binary_marker FROM schema_version WHERE version = ?`,
		CurrentSchemaVersion,
	).Scan(&marker); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("read schema migration marker: %w", err)
	}
	if marker != schemaMigrationCompleteMarker() {
		return false, nil
	}
	// The marker alone cannot prove completion if a ledger record was removed or restored.
	return s.allDataMigrationsApplied()
}

// markSchemaMigrationComplete updates an existing version row. The caller must
// first finish structural changes and verify every registered migration is applied;
// this method must not create a row that could hide incomplete work.
func (s *Store) markSchemaMigrationComplete() error {
	result, err := s.db.Exec(
		`UPDATE schema_version SET binary_marker = ? WHERE version = ?`,
		schemaMigrationCompleteMarker(),
		CurrentSchemaVersion,
	)
	if err != nil {
		return fmt.Errorf("mark schema migration complete: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read schema migration marker update: %w", err)
	}
	if rows != 1 {
		return fmt.Errorf("mark schema migration complete: current schema row missing")
	}
	return nil
}

// SchemaVersion returns the highest recorded version, or zero when the table is empty.
func (s *Store) SchemaVersion() (int, error) {
	var v sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v); err != nil {
		return 0, fmt.Errorf("query schema_version: %w", err)
	}
	if !v.Valid {
		return 0, nil
	}
	return int(v.Int64), nil
}
