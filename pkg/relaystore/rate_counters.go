// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

func (s *Store) IncrementRateCounter(ctx context.Context, did, windowType string, windowStart time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO rate_counters (member_did, window_type, window_start, count)
		 VALUES (?, ?, ?, 1)
		 ON CONFLICT(member_did, window_type, window_start)
		 DO UPDATE SET count = count + 1`,
		did, windowType, formatTime(windowStart),
	)
	return err
}

func (s *Store) GetRateCount(ctx context.Context, did, windowType string, windowStart time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT count FROM rate_counters WHERE member_did = ? AND window_type = ? AND window_start = ?`,
		did, windowType, formatTime(windowStart),
	).Scan(&count)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return count, err
}

// CheckAndIncrementRate returns the prior count and atomically charges one window.
func (s *Store) CheckAndIncrementRate(ctx context.Context, did, windowType string, windowStart time.Time, count, limit int) (int, error) {
	return checkAndIncrementRate(ctx, s.db, did, "", windowType, windowStart, count, limit)
}

func (s *Store) CleanupOldRateCounters(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM rate_counters WHERE window_start < ?`,
		formatTime(before),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetDomainRateCount returns zero for a missing DID/domain/window counter.
func (s *Store) GetDomainRateCount(ctx context.Context, did, domain, windowType string, windowStart time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT count FROM domain_rate_counters WHERE member_did = ? AND domain = ? AND window_type = ? AND window_start = ?`,
		did, domain, windowType, formatTime(windowStart),
	).Scan(&count)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return count, err
}

type SendRateCounts struct {
	Hourly, Daily, DomainHourly, DomainDaily int
}

// GetSendRateCounts reads all four enforced counters in one SQLite snapshot.
func (s *Store) GetSendRateCounts(ctx context.Context, did, domain string, at time.Time) (SendRateCounts, error) {
	at = at.UTC()
	hour, day := formatTime(at.Truncate(time.Hour)), formatTime(at.Truncate(24*time.Hour))
	var counts SendRateCounts
	err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT count FROM rate_counters WHERE member_did=? AND window_type=? AND window_start=?),0),
		COALESCE((SELECT count FROM rate_counters WHERE member_did=? AND window_type=? AND window_start=?),0),
		COALESCE((SELECT count FROM domain_rate_counters WHERE member_did=? AND domain=? AND window_type=? AND window_start=?),0),
		COALESCE((SELECT count FROM domain_rate_counters WHERE member_did=? AND domain=? AND window_type=? AND window_start=?),0)`,
		did, WindowHourly, hour, did, WindowDaily, day,
		did, domain, WindowHourly, hour, did, domain, WindowDaily, day,
	).Scan(&counts.Hourly, &counts.Daily, &counts.DomainHourly, &counts.DomainDaily)
	return counts, err
}

// CheckAndIncrementDomainRate returns the prior count and atomically charges
// one domain window.
func (s *Store) CheckAndIncrementDomainRate(ctx context.Context, did, domain, windowType string, windowStart time.Time, count, limit int) (int, error) {
	return checkAndIncrementRate(ctx, s.db, did, domain, windowType, windowStart, count, limit)
}

// RateLimitExceeded identifies the window that rejected a batch.
type RateLimitExceeded struct {
	Domain      string
	WindowType  string
	WindowStart time.Time
	Current     int
	Limit       int
}

func (e *RateLimitExceeded) Error() string {
	return "rate limit exceeded"
}

type rateCounterDB interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func checkAndIncrementRate(ctx context.Context, db rateCounterDB, did, domain, windowType string, windowStart time.Time, count, limit int) (int, error) {
	if count <= 0 {
		return 0, fmt.Errorf("rate count must be positive")
	}
	query := `INSERT INTO rate_counters (member_did, window_type, window_start, count)
		SELECT ?, ?, ?, ? WHERE ? <= ?
		ON CONFLICT(member_did, window_type, window_start)
		DO UPDATE SET count = count + excluded.count WHERE count <= ? - excluded.count
		RETURNING count`
	args := []any{did, windowType, formatTime(windowStart), count, count, limit, limit}
	read := `SELECT count FROM rate_counters WHERE member_did = ? AND window_type = ? AND window_start = ?`
	readArgs := []any{did, windowType, formatTime(windowStart)}
	if domain != "" {
		query = `INSERT INTO domain_rate_counters (member_did, domain, window_type, window_start, count)
			SELECT ?, ?, ?, ?, ? WHERE ? <= ?
			ON CONFLICT(member_did, domain, window_type, window_start)
			DO UPDATE SET count = count + excluded.count WHERE count <= ? - excluded.count
			RETURNING count`
		args = []any{did, domain, windowType, formatTime(windowStart), count, count, limit, limit}
		read = `SELECT count FROM domain_rate_counters WHERE member_did = ? AND domain = ? AND window_type = ? AND window_start = ?`
		readArgs = []any{did, domain, windowType, formatTime(windowStart)}
	}
	var current int
	err := db.QueryRowContext(ctx, query, args...).Scan(&current)
	if err == nil {
		return current - count, nil
	}
	if err != sql.ErrNoRows {
		return 0, fmt.Errorf("increment rate counter: %w", err)
	}
	if err := db.QueryRowContext(ctx, read, readArgs...).Scan(&current); err != nil && err != sql.ErrNoRows {
		return 0, fmt.Errorf("read rate counter: %w", err)
	}
	return current, &RateLimitExceeded{Domain: domain, WindowType: windowType, WindowStart: windowStart, Current: current, Limit: limit}
}

// CheckAndIncrementSendRates charges all durable send budgets together.
// Domain limits are evaluated before account limits. A rejection or storage
// failure leaves all four counters unchanged.
func (s *Store) CheckAndIncrementSendRates(ctx context.Context, did, domain string, count, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) error {
	if domain == "" || count <= 0 {
		return fmt.Errorf("a send requires a domain and positive recipient count")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := checkAndIncrementSendRates(ctx, tx, did, domain, count, domainHourly, domainDaily, accountHourly, accountDaily, at); err != nil {
		return err
	}
	return tx.Commit()
}

// RefundSendRates returns a definite pre-delivery failure to its original windows.
func (s *Store) RefundSendRates(ctx context.Context, did, domain string, at time.Time) error {
	if domain == "" {
		return fmt.Errorf("a refund requires a domain")
	}
	const count = 1
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at = at.UTC()
	for _, budget := range []struct {
		query string
		args  []any
	}{
		{`UPDATE domain_rate_counters SET count=count-? WHERE member_did=? AND domain=? AND window_type=? AND window_start=? AND count>=?`, []any{count, did, domain, WindowHourly, formatTime(at.Truncate(time.Hour)), count}},
		{`UPDATE domain_rate_counters SET count=count-? WHERE member_did=? AND domain=? AND window_type=? AND window_start=? AND count>=?`, []any{count, did, domain, WindowDaily, formatTime(at.Truncate(24 * time.Hour)), count}},
		{`UPDATE rate_counters SET count=count-? WHERE member_did=? AND window_type=? AND window_start=? AND count>=?`, []any{count, did, WindowHourly, formatTime(at.Truncate(time.Hour)), count}},
		{`UPDATE rate_counters SET count=count-? WHERE member_did=? AND window_type=? AND window_start=? AND count>=?`, []any{count, did, WindowDaily, formatTime(at.Truncate(24 * time.Hour)), count}},
	} {
		result, err := tx.ExecContext(ctx, budget.query, budget.args...)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("refund rate counter: missing or insufficient count")
		}
	}
	return tx.Commit()
}

func checkAndIncrementSendRates(ctx context.Context, tx *sql.Tx, did, domain string, count, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) error {
	at = at.UTC()
	hour := at.Truncate(time.Hour)
	day := at.Truncate(24 * time.Hour)
	for _, budget := range []struct {
		domain string
		window string
		at     time.Time
		limit  int
	}{
		{domain, WindowHourly, hour, domainHourly},
		{domain, WindowDaily, day, domainDaily},
		{"", WindowHourly, hour, accountHourly},
		{"", WindowDaily, day, accountDaily},
	} {
		if _, err := checkAndIncrementRate(ctx, tx, did, budget.domain, budget.window, budget.at, count, budget.limit); err != nil {
			return err
		}
	}
	return nil
}

// CleanupOldDomainRateCounters deletes windows starting before the cutoff.
func (s *Store) CleanupOldDomainRateCounters(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM domain_rate_counters WHERE window_start < ?`,
		formatTime(before),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
