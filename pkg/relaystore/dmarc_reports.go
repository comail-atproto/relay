// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// DMARC aggregate (rua) reports use one dmarc_reports row per report and
// dmarc_records rows per source IP. The composite org_name:report_id key
// deduplicates retries. Pass semantics are defined on DMARCPassRateByDomain.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrDMARCReportExists is returned by InsertDMARCReport when a report with
// the same composite report_id has already been ingested. Callers use
// errors.Is to detect this and skip the duplicate without warning.
var ErrDMARCReportExists = errors.New("dmarc report already ingested")

// DMARCReportRow is one DMARC aggregate report as persisted. Records are
// populated only by GetDMARCReport — list queries return the report rows
// alone to keep dashboard pagination cheap.
type DMARCReportRow struct {
	ID            int64
	InboundID     int64  // 0 if this report came from the backfill rather than live inbound
	ReportID      string // composite "<org_name>:<report_id>" — opaque dedup key
	OrgName       string
	ReporterEmail string
	DateBegin     time.Time
	DateEnd       time.Time
	Domain        string
	Policy        string
	ADKIM         string
	ASPF          string
	IngestedAt    time.Time
	// Agg* fields are populated by ListDMARCReports without loading Records.
	// GetDMARCReport loads Records and leaves these aggregate fields zero.
	AggRecordCount  int64
	AggMessageCount int64
	AggPassCount    int64
	Records         []DMARCRecordRow
}

// DMARCRecordRow is one per-source-IP aggregation within a report.
type DMARCRecordRow struct {
	ID          int64
	ReportID    int64 // FK to dmarc_reports.id — not the composite string
	SourceIP    string
	Count       int64
	Disposition string
	DKIMResult  string
	SPFResult   string
	HeaderFrom  string
	DKIMDomain  string
	SPFDomain   string
	// SourceClass is derived at query time. It is never persisted so changing
	// relay egress configuration immediately reclassifies historical records.
	SourceClass string
}

// DMARCReportFilter narrows ListDMARCReports. Zero values mean "no
// constraint"; Limit defaults to 100 and is capped at 500 to match the
// rest of the relaystore listing conventions.
type DMARCReportFilter struct {
	Domain  string
	OrgName string
	Since   time.Time // date_begin >= since
	Until   time.Time // date_begin < until
	Limit   int
	Offset  int
}

// DMARCPassRate is the aggregate pass/fail counts for one domain.
type DMARCPassRate struct {
	Domain     string
	TotalCount int64
	PassCount  int64
	FailCount  int64
	PassRate   float64 // PassCount / TotalCount; 0 when TotalCount=0
}

// DMARCDailyCount is one day's aggregate pass/fail counts for trend display.
// Date is "YYYY-MM-DD" in UTC, derived from substr(date_begin, 1, 10).
type DMARCDailyCount struct {
	Date      string
	PassCount int64
	FailCount int64
}

// DMARCHealthStoreData bundles relay and other-source rates over 7 and
// 30 days, a relay-only 30-day trend and recent reporters. The in-process
// handler and account clients share this response contract.
type DMARCHealthStoreData struct {
	Rate7d        DMARCPassRate     `json:"rate7d"`
	Rate30d       DMARCPassRate     `json:"rate30d"`
	OtherRate7d   DMARCPassRate     `json:"otherRate7d"`
	OtherRate30d  DMARCPassRate     `json:"otherRate30d"`
	DailyCounts   []DMARCDailyCount `json:"dailyCounts"`
	RecentReports []DMARCReportMeta `json:"recentReports"`
}

const (
	DMARCSourceClassRelay = "comail"
	DMARCSourceClassOther = "other"
)

// SetDMARCRelaySourceIPs configures the outbound IPs that belong to this
// relay. Health scores and alerts are intentionally fail-closed: with no
// configured IPs, no aggregate observation is assumed to be Comail traffic.
func (s *Store) SetDMARCRelaySourceIPs(sourceIPs []string) error {
	seen := make(map[string]struct{}, len(sourceIPs))
	normalized := make([]string, 0, len(sourceIPs))
	for _, raw := range sourceIPs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("invalid DMARC relay source IP %q: %w", raw, err)
		}
		ip := addr.Unmap().String()
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		normalized = append(normalized, ip)
	}
	s.dmarcMu.Lock()
	s.dmarcRelaySourceIPs = normalized
	s.dmarcMu.Unlock()
	return nil
}

func (s *Store) dmarcSourcePredicate(column string, relay bool) (string, []any) {
	s.dmarcMu.RLock()
	ips := append([]string(nil), s.dmarcRelaySourceIPs...)
	s.dmarcMu.RUnlock()
	if len(ips) == 0 {
		if relay {
			return "0 = 1", nil
		}
		return "1 = 1", nil
	}
	args := make([]any, len(ips))
	marks := make([]string, len(ips))
	for i, ip := range ips {
		args[i] = ip
		marks[i] = "?"
	}
	op := "NOT IN"
	if relay {
		op = "IN"
	}
	return fmt.Sprintf("%s(%s) %s (%s)", dmarcCanonicalIPSQLFunction, column, op, strings.Join(marks, ",")), args
}

func (s *Store) classifyDMARCSource(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return DMARCSourceClassOther
	}
	ip := addr.Unmap().String()
	s.dmarcMu.RLock()
	defer s.dmarcMu.RUnlock()
	for _, relayIP := range s.dmarcRelaySourceIPs {
		if ip == relayIP {
			return DMARCSourceClassRelay
		}
	}
	return DMARCSourceClassOther
}

// DMARCReportMeta is a lightweight projection of a recent aggregate
// report for the member's "who is reporting on me" list — reporter
// identity, the window it covers, and the policy that reporter observed.
// No per-record detail; the member dashboard surfaces health, not the
// operator's drill-down (that lives at /admin/reputation/dmarc/{id}).
type DMARCReportMeta struct {
	// ID is the stable report identifier used by the member-owned detail
	// endpoint. It is only returned as part of a health response that has
	// already passed the domain ownership gate.
	ID            int64     `json:"id"`
	OrgName       string    `json:"orgName"`
	ReporterEmail string    `json:"reporterEmail"`
	DateBegin     time.Time `json:"dateBegin"`
	DateEnd       time.Time `json:"dateEnd"`
	Policy        string    `json:"policy"`
}

func (s *Store) migrateDMARCReports() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS dmarc_reports (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			inbound_id      INTEGER NOT NULL DEFAULT 0,
			report_id       TEXT    NOT NULL,
			org_name        TEXT    NOT NULL,
			reporter_email  TEXT    NOT NULL DEFAULT '',
			date_begin      TEXT    NOT NULL,
			date_end        TEXT    NOT NULL,
			domain          TEXT    NOT NULL,
			policy          TEXT    NOT NULL DEFAULT '',
			adkim           TEXT    NOT NULL DEFAULT '',
			aspf            TEXT    NOT NULL DEFAULT '',
			ingested_at     TEXT    NOT NULL
		);
		CREATE UNIQUE INDEX IF NOT EXISTS idx_dmarc_reports_report_id
			ON dmarc_reports(report_id);
		CREATE INDEX IF NOT EXISTS idx_dmarc_reports_domain_date
			ON dmarc_reports(domain, date_begin DESC);
		CREATE INDEX IF NOT EXISTS idx_dmarc_reports_ingested_at
			ON dmarc_reports(ingested_at DESC);
		-- Backs the UNFILTERED report list sort (date_begin DESC, id DESC);
		-- the domain_date index above only helps domain-filtered queries
		-- (chainlink #1290).
		CREATE INDEX IF NOT EXISTS idx_dmarc_reports_date_begin
			ON dmarc_reports(date_begin DESC, id DESC);

		CREATE TABLE IF NOT EXISTS dmarc_records (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			report_id     INTEGER NOT NULL,
			source_ip     TEXT    NOT NULL,
			count         INTEGER NOT NULL DEFAULT 0,
			disposition   TEXT    NOT NULL DEFAULT 'none',
			dkim_result   TEXT    NOT NULL DEFAULT '',
			spf_result    TEXT    NOT NULL DEFAULT '',
			header_from   TEXT    NOT NULL DEFAULT '',
			dkim_domain   TEXT    NOT NULL DEFAULT '',
			spf_domain    TEXT    NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_dmarc_records_report
			ON dmarc_records(report_id);
		CREATE INDEX IF NOT EXISTS idx_dmarc_records_results
			ON dmarc_records(dkim_result, spf_result);
	`)
	if err != nil {
		return fmt.Errorf("create dmarc tables: %w", err)
	}
	return nil
}

// InsertDMARCReport persists one report and its records atomically. On a
// duplicate composite report_id it returns ErrDMARCReportExists (wrapped so
// errors.Is works) — callers should treat that as success-with-skip rather
// than a hard error, since reporters routinely re-mail the same report.
//
// Both inserts run inside the same transaction so a record insert failure
// rolls back the report row too.
func (s *Store) InsertDMARCReport(ctx context.Context, r DMARCReportRow) (int64, error) {
	if r.IngestedAt.IsZero() {
		r.IngestedAt = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin dmarc tx: %w", err)
	}
	// rollback is a no-op after a successful Commit, so this defer is safe.
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO dmarc_reports
		    (inbound_id, report_id, org_name, reporter_email,
		     date_begin, date_end, domain, policy, adkim, aspf, ingested_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.InboundID, r.ReportID, r.OrgName, r.ReporterEmail,
		formatTime(r.DateBegin), formatTime(r.DateEnd), r.Domain,
		r.Policy, r.ADKIM, r.ASPF, formatTime(r.IngestedAt),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return 0, ErrDMARCReportExists
		}
		return 0, fmt.Errorf("insert dmarc report: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("dmarc report last insert id: %w", err)
	}

	for _, rec := range r.Records {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO dmarc_records
			    (report_id, source_ip, count, disposition,
			     dkim_result, spf_result, header_from,
			     dkim_domain, spf_domain)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, rec.SourceIP, rec.Count, defaultStr(rec.Disposition, "none"),
			rec.DKIMResult, rec.SPFResult, rec.HeaderFrom,
			rec.DKIMDomain, rec.SPFDomain,
		); err != nil {
			return 0, fmt.Errorf("insert dmarc record: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit dmarc tx: %w", err)
	}
	return id, nil
}

// IsDMARCReportIngested checks whether a report with the given composite
// report_id has already been persisted. Use this to short-circuit the
// parse step on the hot path before doing expensive XML work.
func (s *Store) IsDMARCReportIngested(ctx context.Context, compositeReportID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM dmarc_reports WHERE report_id = ? LIMIT 1`,
		compositeReportID,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("dmarc ingested check: %w", err)
	}
	return true, nil
}

// GetDMARCReport returns one report including its records. Returns
// (nil, nil) when no row exists for the id, mirroring GetInboundMessage.
func (s *Store) GetDMARCReport(ctx context.Context, id int64) (*DMARCReportRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, inbound_id, report_id, org_name, reporter_email,
		        date_begin, date_end, domain, policy, adkim, aspf, ingested_at
		 FROM dmarc_reports WHERE id = ?`, id)
	report, err := scanDMARCReport(row)
	if err != nil {
		return nil, err
	}
	if report == nil {
		return nil, nil
	}

	// Show the highest-volume sources first, breaking count ties by id.
	recs, err := s.db.QueryContext(ctx,
		`SELECT id, report_id, source_ip, count, disposition,
		        dkim_result, spf_result, header_from, dkim_domain, spf_domain
		 FROM dmarc_records WHERE report_id = ? ORDER BY count DESC, id ASC`, id)
	if err != nil {
		return nil, fmt.Errorf("query dmarc records: %w", err)
	}
	defer recs.Close()
	for recs.Next() {
		var rec DMARCRecordRow
		if err := recs.Scan(
			&rec.ID, &rec.ReportID, &rec.SourceIP, &rec.Count, &rec.Disposition,
			&rec.DKIMResult, &rec.SPFResult, &rec.HeaderFrom,
			&rec.DKIMDomain, &rec.SPFDomain,
		); err != nil {
			return nil, fmt.Errorf("scan dmarc record: %w", err)
		}
		report.Records = append(report.Records, rec)
		report.Records[len(report.Records)-1].SourceClass = s.classifyDMARCSource(rec.SourceIP)
	}
	return report, recs.Err()
}

// GetDMARCReportForMember first verifies that memberDID owns domain, then
// requires the report's domain to match case-insensitively. Callers supply the
// authenticated session DID and numeric report ID. Missing domains, unowned
// domains, missing reports and reports for other domains all return nil, nil
// so the handler can return the same 404 without revealing ownership.
// Database errors are returned separately.
func (s *Store) GetDMARCReportForMember(ctx context.Context, memberDID, domain string, reportID int64) (*DMARCReportRow, error) {
	// Check ownership before fetching the report.
	var owner int
	err := s.accountsDB.QueryRowContext(ctx,
		`SELECT 1 FROM member_domains WHERE domain = ? AND did = ? LIMIT 1`,
		domain, memberDID,
	).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("dmarc report member ownership check: %w", err)
	}

	report, err := s.GetDMARCReport(ctx, reportID)
	if err != nil {
		return nil, err
	}
	if report == nil {
		return nil, nil
	}
	if !strings.EqualFold(report.Domain, domain) {
		// Do not reveal a report for another domain.
		return nil, nil
	}
	return report, nil
}

// ListDMARCReports returns reports matching the filter, newest first by
// date_begin. Records are not loaded — fetch them via GetDMARCReport when
// the user drills in.
func (s *Store) ListDMARCReports(ctx context.Context, f DMARCReportFilter) ([]DMARCReportRow, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	var where []string
	var args []any
	if f.Domain != "" {
		where = append(where, "r.domain = ?")
		args = append(args, f.Domain)
	}
	if f.OrgName != "" {
		where = append(where, "r.org_name = ?")
		args = append(args, f.OrgName)
	}
	if !f.Since.IsZero() {
		where = append(where, "r.date_begin >= ?")
		args = append(args, formatTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, "r.date_begin < ?")
		args = append(args, formatTime(f.Until))
	}

	// Compute per-report record, message, and pass counts via LEFT JOIN
	// because the list query does not load full Records. Pass counts use
	// aligned authentication outcomes (dkim_result = 'pass' or
	// spf_result = 'pass'), matching dmarcReportToRow's detail computation.
	q := `SELECT r.id, r.inbound_id, r.report_id, r.org_name, r.reporter_email,
	             r.date_begin, r.date_end, r.domain, r.policy, r.adkim, r.aspf, r.ingested_at,
	             COUNT(rec.id) AS record_count,
	             COALESCE(SUM(rec.count), 0) AS message_count,
	             COALESCE(SUM(CASE WHEN (rec.dkim_result = 'pass' OR rec.spf_result = 'pass') THEN rec.count ELSE 0 END), 0) AS pass_count
	      FROM dmarc_reports r
	      LEFT JOIN dmarc_records rec ON rec.report_id = r.id`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " GROUP BY r.id ORDER BY r.date_begin DESC, r.id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list dmarc reports: %w", err)
	}
	defer rows.Close()

	var out []DMARCReportRow
	for rows.Next() {
		var r DMARCReportRow
		var begin, end, ingested string
		if err := rows.Scan(
			&r.ID, &r.InboundID, &r.ReportID, &r.OrgName, &r.ReporterEmail,
			&begin, &end, &r.Domain, &r.Policy, &r.ADKIM, &r.ASPF, &ingested,
			&r.AggRecordCount, &r.AggMessageCount, &r.AggPassCount,
		); err != nil {
			return nil, fmt.Errorf("scan dmarc report list row: %w", err)
		}
		r.DateBegin = parseTime(begin)
		r.DateEnd = parseTime(end)
		r.IngestedAt = parseTime(ingested)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DMARCPassRateByDomain returns relay-attributed aggregate pass/fail counts
// for one domain since the given cutoff. With no configured relay IPs it
// returns zero counts rather than treating every source as relay traffic.
//
// Pass means at least one aligned policy_evaluated DKIM/SPF result passed.
// Disposition is a receiver handling decision: none can accompany DMARC
// failure (monitoring or a local override), and pass is a valid disposition
// in current aggregate reports. Raw auth_results are not used here.
//
// memberDID is accepted for AccountStore contract parity with
// GetDeliverability / GetDMARCHealth (keyed (did, domain)) and to drive the
// private /admin/account/member/{did}/dmarc-pass-rate route.
// DMARC aggregate reports are domain-scoped, so the underlying query keys on
// domain alone; the did is unused at the SQL layer and cross-DID access is
// gated upstream by the handler's ListMemberDomains(did) ownership loop.
func (s *Store) DMARCPassRateByDomain(ctx context.Context, memberDID, domain string, since time.Time) (DMARCPassRate, error) {
	_ = memberDID // domain-scoped; kept for AccountStore parity
	return s.dmarcPassRateByDomain(ctx, domain, since, true)
}

// DMARCOtherSourcePassRateByDomain returns observations attributed to
// forwarding, third-party senders, or spoofing rather than this relay.
func (s *Store) DMARCOtherSourcePassRateByDomain(ctx context.Context, domain string, since time.Time) (DMARCPassRate, error) {
	return s.dmarcPassRateByDomain(ctx, domain, since, false)
}

func (s *Store) dmarcPassRateByDomain(ctx context.Context, domain string, since time.Time, relay bool) (DMARCPassRate, error) {
	out := DMARCPassRate{Domain: domain}
	predicate, sourceArgs := s.dmarcSourcePredicate("r.source_ip", relay)
	args := []any{domain, formatTime(since), formatTime(since)}
	args = append(args, sourceArgs...)
	row := s.db.QueryRowContext(ctx,
		`SELECT
		    COALESCE(SUM(r.count), 0) AS total,
		    COALESCE(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END), 0) AS pass
		 FROM dmarc_records r
		 JOIN dmarc_reports rep ON rep.id = r.report_id
		 WHERE rep.domain = ?
		   AND (? = '' OR rep.date_begin >= ?)
		   AND `+predicate,
		args...,
	)
	if err := row.Scan(&out.TotalCount, &out.PassCount); err != nil {
		return out, fmt.Errorf("dmarc pass rate: %w", err)
	}
	out.FailCount = out.TotalCount - out.PassCount
	if out.TotalCount > 0 {
		out.PassRate = float64(out.PassCount) / float64(out.TotalCount)
	}
	return out, nil
}

// DMARCWorstDomains returns relay-source domains meeting minRecords, ordered
// by pass rate ASC, total DESC, domain ASC. Negative minRecords becomes zero;
// limits outside 1..500 default to 50. DMARCAggregateTotals supplies dashboard
// totals across all domains, independently of this table limit.
func (s *Store) DMARCWorstDomains(ctx context.Context, since time.Time, minRecords, limit int) ([]DMARCPassRate, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if minRecords < 0 {
		minRecords = 0
	}
	predicate, sourceArgs := s.dmarcSourcePredicate("r.source_ip", true)
	args := []any{formatTime(since), formatTime(since)}
	args = append(args, sourceArgs...)
	args = append(args, minRecords, limit)
	rows, err := s.db.QueryContext(ctx,
		`SELECT
		    rep.domain,
		    COALESCE(SUM(r.count), 0) AS total,
		    COALESCE(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END), 0) AS pass
		 FROM dmarc_records r
		 JOIN dmarc_reports rep ON rep.id = r.report_id
		 WHERE (? = '' OR rep.date_begin >= ?)
		   AND `+predicate+`
		 GROUP BY rep.domain
		 HAVING SUM(r.count) >= ?
		 ORDER BY (CAST(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END) AS REAL) / SUM(r.count)) ASC,
		          SUM(r.count) DESC,
		          rep.domain ASC
		 LIMIT ?`, args...,
	)
	if err != nil {
		return nil, fmt.Errorf("dmarc worst domains: %w", err)
	}
	defer rows.Close()

	var out []DMARCPassRate
	for rows.Next() {
		var pr DMARCPassRate
		if err := rows.Scan(&pr.Domain, &pr.TotalCount, &pr.PassCount); err != nil {
			return nil, fmt.Errorf("scan dmarc worst domain: %w", err)
		}
		pr.FailCount = pr.TotalCount - pr.PassCount
		if pr.TotalCount > 0 {
			pr.PassRate = float64(pr.PassCount) / float64(pr.TotalCount)
		}
		out = append(out, pr)
	}
	return out, rows.Err()
}

// DMARCAggregateTotals returns relay-source totals across all domains in
// the window, independently of the limited DMARCWorstDomains table.
func (s *Store) DMARCAggregateTotals(ctx context.Context, since time.Time) (total, pass int64, err error) {
	return s.dmarcAggregateTotals(ctx, since, true)
}

// DMARCOtherSourceAggregateTotals returns totals across all domains for
// observations that did not originate from a configured relay IP.
func (s *Store) DMARCOtherSourceAggregateTotals(ctx context.Context, since time.Time) (total, pass int64, err error) {
	return s.dmarcAggregateTotals(ctx, since, false)
}

func (s *Store) dmarcAggregateTotals(ctx context.Context, since time.Time, relay bool) (total, pass int64, err error) {
	predicate, sourceArgs := s.dmarcSourcePredicate("r.source_ip", relay)
	args := []any{formatTime(since), formatTime(since)}
	args = append(args, sourceArgs...)
	row := s.db.QueryRowContext(ctx,
		`SELECT
		    COALESCE(SUM(r.count), 0),
		    COALESCE(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END), 0)
		 FROM dmarc_records r
		 JOIN dmarc_reports rep ON rep.id = r.report_id
		 WHERE (? = '' OR rep.date_begin >= ?)
		   AND `+predicate,
		args...,
	)
	if err := row.Scan(&total, &pass); err != nil {
		return 0, 0, fmt.Errorf("dmarc aggregate totals: %w", err)
	}
	return total, pass, nil
}

// DMARCDailyCounts buckets pass/fail counts by UTC day for trend display.
// If domain == "" all domains are summed. days <= 0 defaults to 30.
//
// Buckets use substr(date_begin, 1, 10) which is the leading "YYYY-MM-DD"
// of the RFC3339 timestamp stored in date_begin — accurate to one day.
func (s *Store) DMARCDailyCounts(ctx context.Context, domain string, days int) ([]DMARCDailyCount, error) {
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)

	var rows *sql.Rows
	var err error
	predicate, sourceArgs := s.dmarcSourcePredicate("r.source_ip", true)
	if domain == "" {
		args := []any{formatTime(cutoff)}
		args = append(args, sourceArgs...)
		rows, err = s.db.QueryContext(ctx,
			`SELECT substr(rep.date_begin, 1, 10) AS day,
			        COALESCE(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END), 0) AS pass,
			        COALESCE(SUM(CASE WHEN (r.dkim_result <> 'pass' AND r.spf_result <> 'pass') THEN r.count ELSE 0 END), 0) AS fail
			 FROM dmarc_records r
			 JOIN dmarc_reports rep ON rep.id = r.report_id
			 WHERE rep.date_begin >= ? AND `+predicate+`
			 GROUP BY day
			 ORDER BY day ASC`,
			args...,
		)
	} else {
		args := []any{domain, formatTime(cutoff)}
		args = append(args, sourceArgs...)
		rows, err = s.db.QueryContext(ctx,
			`SELECT substr(rep.date_begin, 1, 10) AS day,
			        COALESCE(SUM(CASE WHEN (r.dkim_result = 'pass' OR r.spf_result = 'pass') THEN r.count ELSE 0 END), 0) AS pass,
			        COALESCE(SUM(CASE WHEN (r.dkim_result <> 'pass' AND r.spf_result <> 'pass') THEN r.count ELSE 0 END), 0) AS fail
			 FROM dmarc_records r
			 JOIN dmarc_reports rep ON rep.id = r.report_id
			 WHERE rep.domain = ? AND rep.date_begin >= ? AND `+predicate+`
			 GROUP BY day
			 ORDER BY day ASC`,
			args...,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("dmarc daily counts: %w", err)
	}
	defer rows.Close()

	var out []DMARCDailyCount
	for rows.Next() {
		var d DMARCDailyCount
		if err := rows.Scan(&d.Date, &d.PassCount, &d.FailCount); err != nil {
			return nil, fmt.Errorf("scan dmarc daily count: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDMARCHealth computes 7-day and 30-day rates, a 30-day trend and up to
// 10 recent reporters using the current UTC time. The response and its slice
// fields are non-nil on success.
//
// memberDID satisfies the AccountStore interface; the queries are scoped by
// domain alone. Callers must verify domain ownership before calling, as
// the member JSON handlers do.
func (s *Store) GetDMARCHealth(ctx context.Context, memberDID, domain string) (*DMARCHealthStoreData, error) {
	now := time.Now().UTC()
	rate7d, err := s.DMARCPassRateByDomain(ctx, memberDID, domain, now.Add(-7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	rate30d, err := s.DMARCPassRateByDomain(ctx, memberDID, domain, now.Add(-30*24*time.Hour))
	if err != nil {
		return nil, err
	}
	otherRate7d, err := s.DMARCOtherSourcePassRateByDomain(ctx, domain, now.Add(-7*24*time.Hour))
	if err != nil {
		return nil, err
	}
	otherRate30d, err := s.DMARCOtherSourcePassRateByDomain(ctx, domain, now.Add(-30*24*time.Hour))
	if err != nil {
		return nil, err
	}
	daily, err := s.DMARCDailyCounts(ctx, domain, 30)
	if err != nil {
		return nil, err
	}
	if daily == nil {
		daily = []DMARCDailyCount{}
	}
	reports, err := s.ListDMARCReports(ctx, DMARCReportFilter{Domain: domain, Limit: 10})
	if err != nil {
		return nil, err
	}
	recent := make([]DMARCReportMeta, 0, len(reports))
	for _, r := range reports {
		recent = append(recent, DMARCReportMeta{
			ID:            r.ID,
			OrgName:       r.OrgName,
			ReporterEmail: r.ReporterEmail,
			DateBegin:     r.DateBegin,
			DateEnd:       r.DateEnd,
			Policy:        r.Policy,
		})
	}
	return &DMARCHealthStoreData{
		Rate7d:        rate7d,
		Rate30d:       rate30d,
		OtherRate7d:   otherRate7d,
		OtherRate30d:  otherRate30d,
		DailyCounts:   daily,
		RecentReports: recent,
	}, nil
}

func scanDMARCReport(sc scanner) (*DMARCReportRow, error) {
	var r DMARCReportRow
	var begin, end, ingested string
	err := sc.Scan(
		&r.ID, &r.InboundID, &r.ReportID, &r.OrgName, &r.ReporterEmail,
		&begin, &end, &r.Domain, &r.Policy, &r.ADKIM, &r.ASPF, &ingested,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan dmarc report: %w", err)
	}
	r.DateBegin = parseTime(begin)
	r.DateEnd = parseTime(end)
	r.IngestedAt = parseTime(ingested)
	return &r, nil
}

// isUniqueConstraintErr returns true when err is a SQLite UNIQUE constraint
// violation. modernc/sqlite (the driver in use) does not export a typed
// sentinel — like IsSQLiteBusy above, we substring-match on the well-known
// reason string. The phrase is reserved by SQLite for unique-index conflicts
// and won't appear in unrelated driver errors.
func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unique constraint failed")
}

// defaultStr returns def when v is empty.
func defaultStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
