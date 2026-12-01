// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestCleanExpiredPendingEnrollments_SucceedsUnderContention drives
// the retry loop end-to-end: open a write transaction that holds the
// database lock for ~600ms, then call CleanExpiredPendingEnrollments
// concurrently. With the DSN-level busy_timeout(5000) PRAGMA on each
// pooled connection, the cleanup waits for the writer to commit and
// completes without surfacing SQLITE_BUSY. The retry loop adds a
// second layer of safety on top.
//
// Pre-fix repro: this test would observe a "database is locked (5)
// (SQLITE_BUSY)" return because db.Exec("PRAGMA busy_timeout = 5000")
// applied only to the first pool connection.
func TestCleanExpiredPendingEnrollments_SucceedsUnderContention(t *testing.T) {
	tmp := t.TempDir() + "/test.sqlite"
	s, err := newLegacyTestStore(t, tmp)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	// Seed: insert one expired pending enrollment so the cleanup has
	// something concrete to delete. Run before we open the contention
	// transaction so we're not waiting on a lock to insert the row.
	now := time.Now().UTC()
	pe := &PendingEnrollment{
		DID:       "did:plc:contention",
		Domain:    "contention.test",
		Token:     "tok",
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-1 * time.Hour),
	}
	if err := s.CreatePendingEnrollment(context.Background(), pe); err != nil {
		t.Fatalf("CreatePendingEnrollment: %v", err)
	}

	// Open a writing transaction on a different connection and hold
	// it for 400ms — long enough to force the cleanup's first attempt
	// to wait on the busy_timeout, well within the 5000ms window so
	// it succeeds without the retry loop kicking in. (Retry is a
	// secondary safety net for cases where the writer holds past 5s.)
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	// The write has to run on `tx` to take the lock, so the package's
	// InsertMember helper (which always uses s.db) can't be reused here.
	// Keep the column list to the three the `members` schema requires
	// without a default — did, created_at, updated_at — so this seed
	// doesn't re-break every time an optional column is added.
	if _, err := tx.Exec(
		`INSERT INTO members (did, status, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		"did:plc:writer", StatusActive, formatTime(now), formatTime(now),
	); err != nil {
		// A failed seed means the write lock was never taken and the
		// contention this test exists to exercise never happened. That
		// is a failure, not something to skip past.
		_ = tx.Rollback()
		t.Fatalf("seed write-lock holder: %v", err)
	}

	const holdFor = 400 * time.Millisecond

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(holdFor)
		_ = tx.Commit()
	}()

	start := time.Now()
	cleaned, err := s.CleanExpiredPendingEnrollments(context.Background(), now)
	elapsed := time.Since(start)
	<-done // ensure the goroutine finishes so t.TempDir cleanup can drop the file
	if err != nil {
		t.Fatalf("CleanExpiredPendingEnrollments under contention: %v", err)
	}
	if cleaned != 1 {
		t.Errorf("cleaned = %d, want 1 (the seeded expired row)", cleaned)
	}
	// Guard the premise: if the cleanup returned well before the writer
	// committed, it never contended for the write lock and the busy_timeout
	// path this test covers went unexercised. Allow a little slack for
	// coarse timer granularity rather than demanding the full hold.
	if minWait := holdFor - 50*time.Millisecond; elapsed < minWait {
		t.Errorf("cleanup returned after %s, want >= %s — it did not wait on the writer's lock, so contention was never exercised", elapsed, minWait)
	}
}

// TestCleanExpiredPendingEnrollments_NonBusyErrorReturnsImmediately
// pins the early-exit semantic. A constraint or table-missing error
// won't resolve by waiting; the retry loop must break and surface
// the real failure rather than burning three rounds of 250-500-1000ms.
func TestCleanExpiredPendingEnrollments_NonBusyErrorReturnsImmediately(t *testing.T) {
	tmp := t.TempDir() + "/test.sqlite"
	s, err := newLegacyTestStore(t, tmp)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	// Drop the table so the DELETE hits a "no such table" error —
	// the canonical non-busy SQLite failure mode. The retry loop
	// must NOT swallow this into a 3-attempt wait.
	if _, err := s.db.Exec(`DROP TABLE pending_enrollments`); err != nil {
		t.Fatalf("DROP TABLE: %v", err)
	}

	start := time.Now()
	_, err = s.CleanExpiredPendingEnrollments(context.Background(), time.Now())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("CleanExpiredPendingEnrollments after table drop: want error, got nil")
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("non-busy error took %s — retry loop should have exited immediately", elapsed)
	}
	if !strings.Contains(err.Error(), "clean expired pending enrollments") {
		t.Errorf("error %q missing the wrapped prefix", err.Error())
	}
}
