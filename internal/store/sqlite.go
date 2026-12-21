// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Label struct {
	Seq     int64
	Src     string
	URI     string
	Val     string
	Cts     string
	Neg     bool
	Sig     []byte
	RawCBOR []byte
}

type Attestation struct {
	DID           string
	RKey          string // atproto record key
	Domain        string
	DKIMSelectors []string
	RelayMember   bool
	Verified      bool
	LastVerified  time.Time
	CreatedAt     time.Time

	// UpdateVerificationState keeps Verified equal to (Status == "verified")
	// while updating the lifecycle details atomically.
	Status       string    // "pending" | "verified" | "failed"
	FailureKind  string    // "" | "transient" | "action_required" (only meaningful when Status=="failed")
	AttemptCount int       // consecutive verification attempts since last success
	NextCheckAt  time.Time // when the reconciler should next evaluate; zero == due now
	LastError    string    // specific human-readable reason for the latest failure
}

// VerificationState is the atomic state-update payload written by the
// reconciler (and the manual reverify path) for a single attestation. One
// UpdateVerificationState call sets every reconciliation column and keeps the
// legacy verified/last_verified projection in lock-step with Status.
type VerificationState struct {
	Status       string    // "pending" | "verified" | "failed"
	FailureKind  string    // "" | "transient" | "action_required"
	LastError    string    // human-readable reason; cleared on success
	AttemptCount int       // absolute value to store (caller computes increment/reset)
	NextCheckAt  time.Time // next reconciler evaluation; zero == due now
}

// LabelVersion is the atproto label spec version.
const LabelVersion int64 = 1

type Store struct {
	db *sql.DB

	// Label insertion notification for WebSocket subscribers.
	notifyMu sync.Mutex
	notifyCh chan struct{}
}

func New(dsn string) (*Store, error) {
	// Mirror relaystore.NewWithPIIKey — bake the PRAGMAs into the DSN
	// so every pooled connection gets them, not just the first.
	// See internal/relaystore/dsn.go for the rationale.
	dsn = withSQLitePragmas(dsn,
		"busy_timeout(5000)",
		"journal_mode(WAL)",
		"foreign_keys(ON)",
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set busy timeout: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}
	s := &Store{db: db, notifyCh: make(chan struct{})}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// LabelNotify returns a channel that is closed when a new label is inserted.
// Callers should call LabelNotify again after each close to get the next signal.
func (s *Store) LabelNotify() <-chan struct{} {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	return s.notifyCh
}

func (s *Store) notifyLabelInserted() {
	s.notifyMu.Lock()
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
	s.notifyMu.Unlock()
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS labels (
			seq      INTEGER PRIMARY KEY AUTOINCREMENT,
			src      TEXT NOT NULL,
			uri      TEXT NOT NULL,
			val      TEXT NOT NULL,
			cts      TEXT NOT NULL,
			neg      INTEGER NOT NULL DEFAULT 0,
			sig      BLOB NOT NULL,
			raw_cbor BLOB NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_labels_uri ON labels(uri);
		CREATE INDEX IF NOT EXISTS idx_labels_src ON labels(src);
		CREATE INDEX IF NOT EXISTS idx_labels_uri_neg_seq ON labels(uri, neg, seq);

		CREATE TABLE IF NOT EXISTS attestations (
			did            TEXT NOT NULL,
			domain         TEXT NOT NULL,
			rkey           TEXT NOT NULL DEFAULT '',
			dkim_selectors TEXT NOT NULL DEFAULT '[]',
			relay_member   INTEGER NOT NULL DEFAULT 0,
			verified       INTEGER NOT NULL DEFAULT 0,
			last_verified  TEXT NOT NULL DEFAULT '',
			created_at     TEXT NOT NULL,
			status         TEXT NOT NULL DEFAULT 'pending',
			failure_kind   TEXT NOT NULL DEFAULT '',
			attempt_count  INTEGER NOT NULL DEFAULT 0,
			next_check_at  TEXT NOT NULL DEFAULT '',
			last_error     TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (did, domain)
		);
		CREATE INDEX IF NOT EXISTS idx_attestations_did ON attestations(did);

		CREATE TABLE IF NOT EXISTS cursor (
			id     INTEGER PRIMARY KEY CHECK (id = 1),
			cursor INTEGER NOT NULL DEFAULT 0
		);
		INSERT OR IGNORE INTO cursor (id, cursor) VALUES (1, 0);

		CREATE TABLE IF NOT EXISTS revoked_domain_selectors (
			did TEXT NOT NULL, domain TEXT NOT NULL COLLATE NOCASE, selector TEXT NOT NULL COLLATE NOCASE,
			PRIMARY KEY (did, domain, selector)
		);

		-- Persist revocation before deleting attestations or negating labels.
		-- The trigger blocks later ingest; UpsertAttestation maps the abort to
		-- ErrDIDRevoked. ClearRevoked permits re-enrollment. Denials survive restart.
		CREATE TABLE IF NOT EXISTS revoked_dids (
			did        TEXT PRIMARY KEY,
			revoked_at TEXT NOT NULL,
			reason     TEXT NOT NULL DEFAULT ''
		);

		-- BEFORE INSERT fires even when ON CONFLICT resolves to an UPDATE in
		-- UpsertAttestation, so a late jetstream update for a revoked DID is
		-- blocked the same way as a fresh create. The RAISE(ABORT) message
		-- prefix is matched by isDIDRevokedError to surface ErrDIDRevoked.
		CREATE TRIGGER IF NOT EXISTS revoked_dids_block_attestation_insert
			BEFORE INSERT ON attestations
			WHEN EXISTS (SELECT 1 FROM revoked_dids WHERE did = NEW.did)
			BEGIN
				SELECT RAISE(ABORT, 'did_revoked: attestation insert blocked');
			END;
	`)
	if err != nil {
		return err
	}
	return s.migrateAttestationLifecycle()
}

// migrateAttestationLifecycle upgrades existing databases and backfills state
// from the legacy verified flag. Fresh databases already have these columns.
// Each ALTER ignores only the duplicate-column error; other errors are fatal.
func (s *Store) migrateAttestationLifecycle() error {
	alters := []string{
		`ALTER TABLE attestations ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'`,
		`ALTER TABLE attestations ADD COLUMN failure_kind TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE attestations ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE attestations ADD COLUMN next_check_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE attestations ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`,
	}
	added := false
	for _, stmt := range alters {
		if _, err := s.db.Exec(stmt); err != nil {
			if strings.Contains(err.Error(), "duplicate column name") {
				continue // column already present — fresh DB or prior migration
			}
			return fmt.Errorf("migrate attestations lifecycle: %w", err)
		}
		added = true
	}

	// Index on next_check_at backs the reconciler's due-query. Created
	// unconditionally (IF NOT EXISTS) so it exists for fresh DBs too.
	if _, err := s.db.Exec(
		`CREATE INDEX IF NOT EXISTS idx_attestations_next_check_at ON attestations(next_check_at)`,
	); err != nil {
		return fmt.Errorf("create next_check_at index: %w", err)
	}

	if !added {
		return nil // columns already existed → backfill already ran on a prior open
	}

	// Backfill lifecycle columns from the legacy verified bool once when added:
	//   verified=1 -> status='verified'
	//   verified=0 -> status='pending', next_check_at='' (due immediately for the reconciler)
	if _, err := s.db.Exec(
		`UPDATE attestations SET status = 'verified' WHERE verified = 1`,
	); err != nil {
		return fmt.Errorf("backfill verified status: %w", err)
	}
	if _, err := s.db.Exec(
		`UPDATE attestations SET status = 'pending', next_check_at = '' WHERE verified = 0`,
	); err != nil {
		return fmt.Errorf("backfill pending status: %w", err)
	}
	return nil
}

// --- Labels ---

func (s *Store) InsertLabel(ctx context.Context, l *Label) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO labels (src, uri, val, cts, neg, sig, raw_cbor) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		l.Src, l.URI, l.Val, l.Cts, boolToInt(l.Neg), l.Sig, l.RawCBOR,
	)
	if err != nil {
		return 0, fmt.Errorf("insert label: %w", err)
	}
	s.notifyLabelInserted()
	return res.LastInsertId()
}

// GetLabelsByURIPatterns queries labels matching any of the given URI patterns
// in a single query with correct global pagination. Wildcards (*) in patterns
// are converted to SQL LIKE patterns (%).
func (s *Store) GetLabelsByURIPatterns(ctx context.Context, patterns []string, cursor string, limit int) ([]Label, string, error) {
	if len(patterns) == 0 {
		return nil, "", nil
	}

	var conditions []string
	var args []any
	for _, p := range patterns {
		if strings.Contains(p, "*") {
			escaped := strings.ReplaceAll(p, `\`, `\\`)
			escaped = strings.ReplaceAll(escaped, "%", `\%`)
			escaped = strings.ReplaceAll(escaped, "_", `\_`)
			likePattern := strings.ReplaceAll(escaped, "*", "%")
			conditions = append(conditions, `uri LIKE ? ESCAPE '\'`)
			args = append(args, likePattern)
		} else {
			conditions = append(conditions, "uri = ?")
			args = append(args, p)
		}
	}

	query := `SELECT seq, src, uri, val, cts, neg, sig, raw_cbor FROM labels WHERE (` + strings.Join(conditions, " OR ") + `)`
	if cursor != "" {
		query += ` AND seq > ?`
		args = append(args, cursor)
	}
	query += ` ORDER BY seq ASC LIMIT ?`
	args = append(args, limit)

	return s.queryLabels(ctx, query, args)
}

func (s *Store) GetLabelsSince(ctx context.Context, seq int64, limit int) ([]Label, error) {
	query := `SELECT seq, src, uri, val, cts, neg, sig, raw_cbor FROM labels WHERE seq > ? ORDER BY seq ASC LIMIT ?`
	labels, _, err := s.queryLabels(ctx, query, []any{seq, limit})
	return labels, err
}

// GetActiveLabelsForDID returns labels currently active for the given DID.
// INVARIANT: label URI always equals the subject DID (set by ReconcileLabels).
// This allows us to query by URI = DID. If labels are ever created with a
// different URI format (e.g. AT-URI), this query must be updated.
func (s *Store) GetActiveLabelsForDID(ctx context.Context, did string) ([]Label, error) {
	// A label is active if there is no later negation for the same (src, uri, val).
	query := `
		SELECT l.seq, l.src, l.uri, l.val, l.cts, l.neg, l.sig, l.raw_cbor
		FROM labels l
		WHERE l.uri = ? AND l.neg = 0
		AND NOT EXISTS (
			SELECT 1 FROM labels n
			WHERE n.uri = l.uri AND n.src = l.src AND n.val = l.val
			AND n.neg = 1 AND n.seq > l.seq
		)
		ORDER BY l.seq ASC
	`
	labels, _, err := s.queryLabels(ctx, query, []any{did})
	return labels, err
}

func (s *Store) queryLabels(ctx context.Context, query string, args []any) ([]Label, string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", fmt.Errorf("query labels: %w", err)
	}
	defer rows.Close()

	var labels []Label
	var lastSeq int64
	for rows.Next() {
		var l Label
		var neg int
		if err := rows.Scan(&l.Seq, &l.Src, &l.URI, &l.Val, &l.Cts, &neg, &l.Sig, &l.RawCBOR); err != nil {
			return nil, "", fmt.Errorf("scan label: %w", err)
		}
		l.Neg = neg != 0
		lastSeq = l.Seq
		labels = append(labels, l)
	}

	var nextCursor string
	if lastSeq > 0 {
		nextCursor = fmt.Sprintf("%d", lastSeq)
	}
	return labels, nextCursor, rows.Err()
}

// --- Attestations ---

func (s *Store) UpsertAttestation(ctx context.Context, a *Attestation) error {
	// Return a typed denial early. The database trigger still blocks inserts
	// if revocation commits between this check and the write.
	revoked, err := s.IsRevoked(ctx, a.DID)
	if err != nil {
		return fmt.Errorf("upsert attestation: check revoked: %w", err)
	}
	if revoked {
		return ErrDIDRevoked
	}
	selectors, err := json.Marshal(a.DKIMSelectors)
	if err != nil {
		return fmt.Errorf("marshal selectors: %w", err)
	}
	status := a.Status
	if status == "" {
		status = "pending"
	}
	// Check revocation within the write so a concurrent revoke cannot race it.
	// Keeping this check in the upsert lets older binaries use the same database.
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO attestations (did, domain, rkey, dkim_selectors, relay_member, verified, last_verified, created_at, status, failure_kind, attempt_count, next_check_at, last_error)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM revoked_domain_selectors r, json_each(?) k
			WHERE r.did = ? AND r.domain = ? AND lower(k.value) IN (r.selector, r.selector || 'r', r.selector || 'e')
		 )
		 ON CONFLICT(did, domain) DO UPDATE SET
			rkey           = excluded.rkey,
			dkim_selectors = excluded.dkim_selectors,
			relay_member   = excluded.relay_member,
			(verified, last_verified, status) = (
				SELECT CASE WHEN keep_verified THEN 1 ELSE excluded.verified END,
				       CASE WHEN keep_verified THEN attestations.last_verified ELSE excluded.last_verified END,
				       CASE WHEN keep_verified THEN 'verified' ELSE excluded.status END
				FROM (SELECT attestations.verified = 1 AND excluded.status = 'pending'
				             AND attestations.rkey = excluded.rkey
				             AND (SELECT json_group_array(value ORDER BY value) FROM json_each(attestations.dkim_selectors))
				               = (SELECT json_group_array(value ORDER BY value) FROM json_each(excluded.dkim_selectors))
				             AND attestations.relay_member = excluded.relay_member AS keep_verified)
			),
			failure_kind   = excluded.failure_kind,
			attempt_count  = excluded.attempt_count,
			next_check_at  = excluded.next_check_at,
			last_error     = excluded.last_error`,
		a.DID, a.Domain, a.RKey, string(selectors), boolToInt(a.RelayMember),
		boolToInt(a.Verified), formatTime(a.LastVerified), formatTime(a.CreatedAt),
		status, a.FailureKind, a.AttemptCount, formatTime(a.NextCheckAt), a.LastError,
		string(selectors), a.DID, a.Domain,
	)
	if err != nil {
		if isDIDRevokedError(err) {
			return ErrDIDRevoked
		}
		return fmt.Errorf("upsert attestation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("upsert attestation: %w", err)
	}
	if n == 0 {
		return ErrDomainRevoked
	}
	return nil
}

// attestationColumns is the canonical SELECT column list for attestation rows.
// Every read path uses it so the order matches scanAttestationFrom exactly.
const attestationColumns = `did, domain, rkey, dkim_selectors, relay_member, verified, last_verified, created_at, status, failure_kind, attempt_count, next_check_at, last_error`

func (s *Store) GetAttestation(ctx context.Context, did, domain string) (*Attestation, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+attestationColumns+`
		 FROM attestations WHERE did = ? AND domain = ?`,
		did, domain,
	)
	return scanAttestationFrom(row)
}

func (s *Store) DeleteAttestation(ctx context.Context, did, domain string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM attestations WHERE did = ? AND domain = ?`, did, domain,
	)
	return err
}

// DeleteAttestationByRKey deletes an attestation by its atproto record key.
// Used for Jetstream delete events where only the rkey is available.
func (s *Store) DeleteAttestationByRKey(ctx context.Context, did, rkey string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM attestations WHERE did = ? AND rkey = ?`, did, rkey,
	)
	return err
}

// DeleteCheckedAttestation removes the enrollment observed before a PDS lookup.
func (s *Store) DeleteCheckedAttestation(ctx context.Context, a *Attestation) (bool, error) {
	selectors, err := json.Marshal(a.DKIMSelectors)
	if err != nil {
		return false, fmt.Errorf("marshal selectors: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM attestations WHERE `+attestationMatches,
		a.DID, a.Domain, a.RKey, string(selectors), boolToInt(a.RelayMember))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n != 0, err
}

const attestationMatches = `did = ? AND domain = ? AND rkey = ? AND dkim_selectors = ? AND relay_member = ?`

// DeleteAllAttestationsForDID removes a DID's attestations. Revocation must
// record the deny entry first so concurrent ingest cannot recreate them.
func (s *Store) DeleteAllAttestationsForDID(ctx context.Context, did string) (int, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM attestations WHERE did = ?`, did,
	)
	if err != nil {
		return 0, fmt.Errorf("delete attestations for DID: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return int(n), nil
}

// GetAttestationsForDID returns all attestations for a given DID.
// Used by ReconcileLabels to compute the desired label set.
func (s *Store) GetAttestationsForDID(ctx context.Context, did string) ([]Attestation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+attestationColumns+`
		 FROM attestations WHERE did = ?`, did,
	)
	if err != nil {
		return nil, fmt.Errorf("get attestations for DID: %w", err)
	}
	defer rows.Close()

	var atts []Attestation
	for rows.Next() {
		a, err := scanAttestationFrom(rows)
		if err != nil {
			return nil, err
		}
		atts = append(atts, *a)
	}
	return atts, rows.Err()
}

func (s *Store) ListAttestations(ctx context.Context) ([]Attestation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+attestationColumns+` FROM attestations`,
	)
	if err != nil {
		return nil, fmt.Errorf("list attestations: %w", err)
	}
	defer rows.Close()

	var atts []Attestation
	for rows.Next() {
		a, err := scanAttestationFrom(rows)
		if err != nil {
			return nil, err
		}
		atts = append(atts, *a)
	}
	return atts, rows.Err()
}

// CountAttestationsByStatus counts rows per lifecycle status. Absent statuses
// are omitted; metric callers must reset their missing series to zero.
func (s *Store) CountAttestationsByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT status, COUNT(*) FROM attestations GROUP BY status`,
	)
	if err != nil {
		return nil, fmt.Errorf("count attestations by status: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, fmt.Errorf("scan status count: %w", err)
		}
		counts[status] = n
	}
	return counts, rows.Err()
}

// scanner is satisfied by both *sql.Row and *sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

func scanAttestationFrom(sc scanner) (*Attestation, error) {
	var a Attestation
	var selJSON string
	var relay, verified int
	var lastVerified, createdAt, nextCheckAt string

	err := sc.Scan(
		&a.DID, &a.Domain, &a.RKey, &selJSON, &relay, &verified, &lastVerified, &createdAt,
		&a.Status, &a.FailureKind, &a.AttemptCount, &nextCheckAt, &a.LastError,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan attestation: %w", err)
	}

	if err := json.Unmarshal([]byte(selJSON), &a.DKIMSelectors); err != nil {
		return nil, fmt.Errorf("unmarshal selectors: %w", err)
	}
	a.RelayMember = relay != 0
	a.Verified = verified != 0
	a.LastVerified = parseTime(lastVerified)
	a.CreatedAt = parseTime(createdAt)
	a.NextCheckAt = parseTime(nextCheckAt)
	return &a, nil
}

// DueAttestations returns attestations the reconciler should evaluate at now:
// rows with an empty next_check_at (due immediately) or an RFC3339 timestamp at or before now.
// Backed by idx_attestations_next_check_at.
//
// Lexicographic comparison on RFC3339 strings is sound because formatTime writes
// fixed-width UTC ("Z") timestamps. Empty strings sort before any timestamp.
func (s *Store) DueAttestations(ctx context.Context, now time.Time) ([]Attestation, error) {
	nowStr := formatTime(now.UTC())
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+attestationColumns+`
		 FROM attestations
		 WHERE next_check_at = '' OR next_check_at <= ?`,
		nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("due attestations: %w", err)
	}
	defer rows.Close()

	var atts []Attestation
	for rows.Next() {
		a, err := scanAttestationFrom(rows)
		if err != nil {
			return nil, err
		}
		atts = append(atts, *a)
	}
	return atts, rows.Err()
}

// ErrAttestationChanged means a check's enrollment was removed or replaced.
var ErrAttestationChanged = errors.New("attestation changed")

// MarkAttestationDue schedules a check for the observed enrollment without changing its verification.
func (s *Store) MarkAttestationDue(ctx context.Context, a *Attestation) error {
	selectors, err := json.Marshal(a.DKIMSelectors)
	if err != nil {
		return fmt.Errorf("marshal selectors: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE attestations SET next_check_at = '' WHERE `+attestationMatches,
		a.DID, a.Domain, a.RKey, string(selectors), boolToInt(a.RelayMember))
	if err != nil {
		return fmt.Errorf("mark attestation due: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark attestation due: %w", err)
	}
	if n == 0 {
		return ErrAttestationChanged
	}
	return nil
}

// UpdateVerificationState applies one atomic state transition to the observed
// attestation after a check. It sets every lifecycle column and keeps the legacy
// verified/last_verified projection in lock-step with Status:
//
//   - verified = 1 and last_verified = now  ⟺  st.Status == "verified"
//   - otherwise verified = 0 and last_verified is left untouched (we never
//     clear the last-known-good timestamp on a transient blip).
//
// failure_kind and last_error are stored verbatim; the caller is responsible
// for clearing them on success (st.FailureKind == "" / st.LastError == "").
func (s *Store) UpdateVerificationState(ctx context.Context, a *Attestation, st VerificationState) error {
	selectors, err := json.Marshal(a.DKIMSelectors)
	if err != nil {
		return fmt.Errorf("marshal selectors: %w", err)
	}
	verified := boolToInt(st.Status == "verified")
	res, err := s.db.ExecContext(ctx,
		`UPDATE attestations
		 SET status = ?, failure_kind = ?, last_error = ?, attempt_count = ?,
		     next_check_at = ?, verified = ?, last_verified = CASE WHEN ? THEN ? ELSE last_verified END
		 WHERE `+attestationMatches,
		st.Status, st.FailureKind, st.LastError, st.AttemptCount, formatTime(st.NextCheckAt),
		verified, verified, formatTime(time.Now().UTC()),
		a.DID, a.Domain, a.RKey, string(selectors), boolToInt(a.RelayMember),
	)
	if err != nil {
		return fmt.Errorf("update verification state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update verification state: %w", err)
	}
	if n == 0 {
		return ErrAttestationChanged
	}
	return nil
}

// --- Cursor ---

func (s *Store) GetCursor(ctx context.Context) (int64, error) {
	var cursor int64
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM cursor WHERE id = 1`).Scan(&cursor)
	if err != nil {
		return 0, fmt.Errorf("get cursor: %w", err)
	}
	return cursor, nil
}

func (s *Store) SetCursor(ctx context.Context, cursor int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE cursor SET cursor = ? WHERE id = 1`, cursor,
	)
	return err
}

// --- Stats ---

// Stats holds counts for metrics.
type Stats struct {
	Labels       int64
	Attestations int64
}

// Stats returns aggregate counts for metrics.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM labels`).Scan(&st.Labels)
	if err != nil {
		return st, fmt.Errorf("count labels: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attestations`).Scan(&st.Attestations)
	if err != nil {
		return st, fmt.Errorf("count attestations: %w", err)
	}
	return st, nil
}

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// --- helpers ---

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		log.Printf("parseTime: invalid RFC3339 value %q: %v", s, err)
		return time.Time{}
	}
	return t
}
