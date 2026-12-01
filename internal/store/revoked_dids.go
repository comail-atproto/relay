// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrDIDRevoked denies attestation ingest for a revoked DID. Event and bootstrap
// handlers should log and drop that row without aborting ingestion.
var ErrDIDRevoked = errors.New("did revoked")

// triggerAbortPrefix is the leading text of the SQLite error raised by the
// revoked_dids_block_attestation_insert trigger. modernc.org/sqlite surfaces
// trigger RAISE(ABORT) messages as "constraint failed: <message>" or
// "ABORT: <message>" depending on the path, so we match the unique discriminator.
const triggerAbortPrefix = "did_revoked"

// isDIDRevokedError reports whether err is the SQLite constraint error raised
// by the revoked-DID trigger. We string-match the discriminator the trigger
// emits because modernc.org/sqlite does not export a typed sentinel for trigger
// aborts — but the discriminator is unique to this trigger.
func isDIDRevokedError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), triggerAbortPrefix)
}

// MarkRevoked records the DID as denied. Idempotent: re-marking does not
// duplicate rows or fail. The revoked_at timestamp updates to the most recent
// call so observability surfaces show the latest reason/time.
//
// Step 0 of /admin/revoke must call this BEFORE deleting attestations or
// negating labels — otherwise a concurrent jetstream event can re-insert the
// attestation row between the delete and the deny landing.
func (s *Store) MarkRevoked(ctx context.Context, did, reason string) error {
	if did == "" {
		return fmt.Errorf("MarkRevoked: empty did")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO revoked_dids (did, revoked_at, reason) VALUES (?, ?, ?)
		 ON CONFLICT(did) DO UPDATE SET revoked_at = excluded.revoked_at, reason = excluded.reason`,
		did, formatTime(time.Now().UTC()), reason)
	if err != nil {
		return fmt.Errorf("mark revoked: %w", err)
	}
	return nil
}

// IsRevoked reports whether the DID is currently in the deny list. Read on
// every attestation ingest path as a fast-path before touching the trigger
// (the trigger is the race-tight safety net; this read keeps the error path
// clean and lets handlers emit a typed sentinel without parsing SQL errors).
func (s *Store) IsRevoked(ctx context.Context, did string) (bool, error) {
	if did == "" {
		return false, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM revoked_dids WHERE did = ?`, did).Scan(&one)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("is revoked: %w", err)
	}
	return true, nil
}

// ClearRevoked unblocks future ingest. Removing an absent entry is a no-op.
func (s *Store) ClearRevoked(ctx context.Context, did string) error {
	if did == "" {
		return fmt.Errorf("ClearRevoked: empty did")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM revoked_dids WHERE did = ?`, did); err != nil {
		return fmt.Errorf("clear revoked: %w", err)
	}
	return nil
}
