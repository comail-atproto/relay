# relaystore test data

Fixtures for Relay database migration tests.

## `prod-snapshot.sqlite` (optional, gitignored if huge)

A sanitized snapshot of a Relay database at v23 or v24. The dry-run test copies
it to a temporary file, opens it on the current schema, and clears the migration
ledger on that copy before testing the registered data migrations with
`ATMOS_DATA_MIGRATION_DRY_RUN=true`.

Without a snapshot, `TestMigrationsDryRunAgainstFixture` uses synthetic mail and
Sentinel records in a temporary split database.

### Producing one

See `CONTRIBUTING.md` § "Migration dry-run gate (operator note)" for
the PII-scrubbing checklist. The fixture is read-only — the test
copies it to a temp working file before opening with dry-run.

## `v23_domain_offerings.sql`

The production v23 definitions for offering tables, claims, and their indexes.
`TestDropRelayAccountTables` adds them to a populated test database. Set
`RELAY_V23_SCHEMA_SQL` to a complete schema-only v23 dump to also run the
migration against that schema in a temporary database.
