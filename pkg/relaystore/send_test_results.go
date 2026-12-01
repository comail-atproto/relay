// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"fmt"
	"time"
)

// sendTestResultsRetention is the per-domain history limit. RecordSendTest
// prunes older rows after insertion; pruning is best effort.
const sendTestResultsRetention = 100

// SendTestResult records a test send to one receiver. Zero FetchedAt and
// empty result fields mean the send has not yet been observed at the receiver.
type SendTestResult struct {
	ID             int64
	Domain         string
	Receiver       string
	MessageID      string
	SentAt         int64
	FetchedAt      int64
	DKIMResult     string
	SPFResult      string
	DMARCResult    string
	RawAuthResults string
}

// RecordSendTest inserts a new pending row for a freshly-issued test
// send. Called from the admin endpoint after the underlying
// SendTestEmail returns nil. Returns the row id.
func (s *Store) RecordSendTest(ctx context.Context, domain, receiver, messageID string, sentAt time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO send_test_results (domain, receiver, message_id, sent_at) VALUES (?, ?, ?, ?)`,
		domain, receiver, messageID, sentAt.Unix(),
	)
	if err != nil {
		return 0, fmt.Errorf("insert send_test_results: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("send_test_results last id: %w", err)
	}
	// Pruning must not fail a test send that has already succeeded.
	if _, derr := s.db.ExecContext(ctx,
		`DELETE FROM send_test_results
		  WHERE domain = ?
		    AND id NOT IN (
		        SELECT id FROM send_test_results
		         WHERE domain = ?
		         ORDER BY sent_at DESC, id DESC
		         LIMIT ?)`,
		domain, domain, sendTestResultsRetention,
	); derr != nil {
		// The row is recorded; ignore pruning failures.
		_ = derr
	}
	return id, nil
}

// UpdateSendTestResult stores receiver Authentication-Results for a
// previously recorded message ID. The admin endpoint accepts pasted headers.
func (s *Store) UpdateSendTestResult(ctx context.Context, messageID, dkim, spf, dmarc, raw string, fetchedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE send_test_results
		   SET fetched_at = ?, dkim_result = ?, spf_result = ?, dmarc_result = ?, raw_auth_results = ?
		 WHERE message_id = ?`,
		fetchedAt.Unix(), dkim, spf, dmarc, raw, messageID,
	)
	if err != nil {
		return fmt.Errorf("update send_test_results: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("send_test_results rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("no send_test_results row for message_id %q", messageID)
	}
	return nil
}

// CountDistinctReceiversWithDKIMPass counts receiver mailboxes with a
// DKIM pass for the domain. No matches return zero. Callers decide whether
// the count meets their warmup-eligibility threshold.
func (s *Store) CountDistinctReceiversWithDKIMPass(ctx context.Context, domain string) (int, error) {
	var n int
	row := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT receiver) FROM send_test_results
		 WHERE domain = ? AND dkim_result = 'pass'`,
		domain,
	)
	if err := row.Scan(&n); err != nil {
		return 0, fmt.Errorf("count dkim_pass receivers: %w", err)
	}
	return n, nil
}

// ListSendTestResults returns all rows for a domain ordered by
// sent_at descending. Includes both pending and observed sends.
func (s *Store) ListSendTestResults(ctx context.Context, domain string, limit int) ([]SendTestResult, error) {
	if limit <= 0 || limit > 500 {
		limit = sendTestResultsRetention
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain, receiver, message_id, sent_at, fetched_at, dkim_result, spf_result, dmarc_result, raw_auth_results
		   FROM send_test_results WHERE domain = ? ORDER BY sent_at DESC, id DESC LIMIT ?`,
		domain, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query send_test_results: %w", err)
	}
	defer rows.Close()
	var out []SendTestResult
	for rows.Next() {
		var r SendTestResult
		if err := rows.Scan(&r.ID, &r.Domain, &r.Receiver, &r.MessageID, &r.SentAt, &r.FetchedAt, &r.DKIMResult, &r.SPFResult, &r.DMARCResult, &r.RawAuthResults); err != nil {
			return nil, fmt.Errorf("scan send_test_results: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
