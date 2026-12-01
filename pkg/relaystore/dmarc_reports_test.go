// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"
	"time"
)

func newDMARCStore(t *testing.T) *Store {
	t.Helper()
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := s.SetDMARCRelaySourceIPs([]string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "2.2.2.1", "2.2.2.2",
		"3.3.3.3", "9.9.9.9", "198.51.100.1", "203.0.113.1",
		"192.0.2.1", "192.0.2.2",
	}); err != nil {
		t.Fatalf("configure DMARC relay IPs: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestDMARCReports_MigrationIdempotent(t *testing.T) {
	s := newDMARCStore(t)
	if err := s.migrateDMARCReports(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if err := s.migrateDMARCReports(); err != nil {
		t.Fatalf("third migrate: %v", err)
	}
}

// seedDMARCReport inserts a report with optional record set. Fields not
// specified by mutate get reasonable defaults so individual tests stay short.
func seedDMARCReport(t *testing.T, s *Store, mutate func(*DMARCReportRow)) int64 {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	r := DMARCReportRow{
		InboundID:     0,
		ReportID:      "google.com:default-id-" + time.Now().UTC().Format(time.RFC3339Nano),
		OrgName:       "google.com",
		ReporterEmail: "noreply-dmarc-support@google.com",
		DateBegin:     now.Add(-24 * time.Hour),
		DateEnd:       now,
		Domain:        "example.com",
		Policy:        "none",
		ADKIM:         "r",
		ASPF:          "r",
		IngestedAt:    now,
	}
	if mutate != nil {
		mutate(&r)
	}
	id, err := s.InsertDMARCReport(context.Background(), r)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return id
}

func TestListDMARCReports_Aggregates(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.Domain = "agg.example"
		r.ReportID = "google.com:agg-1"
		r.Records = []DMARCRecordRow{
			{SourceIP: "1.1.1.1", Count: 100, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "2.2.2.2", Count: 40, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "3.3.3.3", Count: 10, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
		}
	})

	rows, err := s.ListDMARCReports(ctx, DMARCReportFilter{Domain: "agg.example"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	r := rows[0]
	if r.AggRecordCount != 3 {
		t.Errorf("AggRecordCount = %d, want 3", r.AggRecordCount)
	}
	if r.AggMessageCount != 150 {
		t.Errorf("AggMessageCount = %d, want 150 (100+40+10)", r.AggMessageCount)
	}
	if r.AggPassCount != 140 {
		t.Errorf("AggPassCount = %d, want 140 (the two aligned DKIM passes)", r.AggPassCount)
	}
	if len(r.Records) != 0 {
		t.Errorf("list row should not hydrate full Records, got %d", len(r.Records))
	}
}

func TestDMARCReports_InsertAndGet(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	in := DMARCReportRow{
		InboundID:     42,
		ReportID:      "google.com:abc-123",
		OrgName:       "google.com",
		ReporterEmail: "noreply-dmarc-support@google.com",
		DateBegin:     now.Add(-24 * time.Hour),
		DateEnd:       now,
		Domain:        "example.com",
		Policy:        "quarantine",
		ADKIM:         "s",
		ASPF:          "r",
		IngestedAt:    now,
		Records: []DMARCRecordRow{
			{
				SourceIP:    "203.0.113.10",
				Count:       7,
				Disposition: "none",
				DKIMResult:  "pass",
				SPFResult:   "pass",
				HeaderFrom:  "example.com",
				DKIMDomain:  "example.com",
				SPFDomain:   "example.com",
			},
			{
				SourceIP:    "198.51.100.7",
				Count:       3,
				Disposition: "quarantine",
				DKIMResult:  "fail",
				SPFResult:   "fail",
				HeaderFrom:  "example.com",
			},
		},
	}
	id, err := s.InsertDMARCReport(ctx, in)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero report id")
	}

	got, err := s.GetDMARCReport(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("report not found after insert")
	}
	if got.ReportID != "google.com:abc-123" {
		t.Errorf("report_id = %q", got.ReportID)
	}
	if got.OrgName != "google.com" {
		t.Errorf("org_name = %q", got.OrgName)
	}
	if got.Domain != "example.com" {
		t.Errorf("domain = %q", got.Domain)
	}
	if got.Policy != "quarantine" {
		t.Errorf("policy = %q", got.Policy)
	}
	if got.InboundID != 42 {
		t.Errorf("inbound_id = %d", got.InboundID)
	}
	if !got.DateBegin.Equal(in.DateBegin) {
		t.Errorf("date_begin = %v, want %v", got.DateBegin, in.DateBegin)
	}
	if !got.DateEnd.Equal(in.DateEnd) {
		t.Errorf("date_end = %v, want %v", got.DateEnd, in.DateEnd)
	}
	if len(got.Records) != 2 {
		t.Fatalf("records = %d, want 2", len(got.Records))
	}
	if got.Records[0].SourceIP != "203.0.113.10" {
		t.Errorf("records[0] source_ip = %q", got.Records[0].SourceIP)
	}
	if got.Records[0].Count != 7 {
		t.Errorf("records[0] count = %d", got.Records[0].Count)
	}
	if got.Records[1].Disposition != "quarantine" {
		t.Errorf("records[1] disposition = %q", got.Records[1].Disposition)
	}
}

func TestDMARCReports_GetMissingReturnsNil(t *testing.T) {
	s := newDMARCStore(t)
	got, err := s.GetDMARCReport(context.Background(), 9999)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestDMARCReports_DedupReturnsSentinel(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	r := DMARCReportRow{
		ReportID:   "google.com:dup-1",
		OrgName:    "google.com",
		DateBegin:  now.Add(-24 * time.Hour),
		DateEnd:    now,
		Domain:     "example.com",
		IngestedAt: now,
	}
	if _, err := s.InsertDMARCReport(ctx, r); err != nil {
		t.Fatalf("first insert: %v", err)
	}

	_, err := s.InsertDMARCReport(ctx, r)
	if !errors.Is(err, ErrDMARCReportExists) {
		t.Fatalf("err = %v, want ErrDMARCReportExists", err)
	}

	// And IsDMARCReportIngested must agree.
	got, err := s.IsDMARCReportIngested(ctx, "google.com:dup-1")
	if err != nil {
		t.Fatalf("ingested check: %v", err)
	}
	if !got {
		t.Error("expected IsDMARCReportIngested true")
	}
	miss, err := s.IsDMARCReportIngested(ctx, "google.com:no-such")
	if err != nil {
		t.Fatalf("ingested check 2: %v", err)
	}
	if miss {
		t.Error("expected IsDMARCReportIngested false for unknown id")
	}
}

func TestDMARCReports_List_FilterByDomain(t *testing.T) {
	s := newDMARCStore(t)
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "g:a"
		r.Domain = "example.com"
	})
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "g:b"
		r.Domain = "other.example"
	})
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "g:c"
		r.Domain = "example.com"
	})

	rows, err := s.ListDMARCReports(context.Background(), DMARCReportFilter{Domain: "example.com"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	for _, r := range rows {
		if r.Domain != "example.com" {
			t.Errorf("unexpected domain %q", r.Domain)
		}
	}
}

func TestDMARCReports_List_FilterByOrgName(t *testing.T) {
	s := newDMARCStore(t)
	seedDMARCReport(t, s, func(r *DMARCReportRow) { r.ReportID = "g:a"; r.OrgName = "google.com" })
	seedDMARCReport(t, s, func(r *DMARCReportRow) { r.ReportID = "y:a"; r.OrgName = "yahoo.com" })
	seedDMARCReport(t, s, func(r *DMARCReportRow) { r.ReportID = "g:b"; r.OrgName = "google.com" })

	rows, err := s.ListDMARCReports(context.Background(), DMARCReportFilter{OrgName: "google.com"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
}

func TestDMARCReports_List_FilterByDateRange(t *testing.T) {
	s := newDMARCStore(t)
	base := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "a"
		r.DateBegin = base.Add(-24 * time.Hour)
	})
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "b"
		r.DateBegin = base
	})
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "c"
		r.DateBegin = base.Add(24 * time.Hour)
	})
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.ReportID = "d"
		r.DateBegin = base.Add(48 * time.Hour)
	})

	rows, err := s.ListDMARCReports(context.Background(), DMARCReportFilter{
		Since: base,
		Until: base.Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	// [base, base+48h) matches b and c, excludes a and d.
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
}

func TestDMARCReports_List_PaginationAndCap(t *testing.T) {
	s := newDMARCStore(t)
	for i := 0; i < 3; i++ {
		seedDMARCReport(t, s, func(r *DMARCReportRow) {
			r.ReportID = "g:" + time.Now().UTC().Format(time.RFC3339Nano) + "-" + strconv.Itoa(i)
		})
	}
	// limit=0 → defaults to 100, returns all 3 rows
	rows, err := s.ListDMARCReports(context.Background(), DMARCReportFilter{})
	if err != nil {
		t.Fatalf("list default: %v", err)
	}
	if len(rows) != 3 {
		t.Errorf("default limit: got %d rows, want 3", len(rows))
	}
	// limit=1000 → capped at 500, still returns 3
	rows, err = s.ListDMARCReports(context.Background(), DMARCReportFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("list capped: %v", err)
	}
	if len(rows) != 3 {
		t.Errorf("capped limit: got %d rows, want 3", len(rows))
	}
}

func TestDMARCReports_PassRateByDomain(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()

	_, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID:  "google.com:passrate-1",
		OrgName:   "google.com",
		Domain:    "example.com",
		DateBegin: time.Now().UTC().Add(-time.Hour),
		DateEnd:   time.Now().UTC(),
		Records: []DMARCRecordRow{
			{SourceIP: "1.1.1.1", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "1.1.1.2", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "1.1.1.3", Count: 1, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
		},
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	pr, err := s.DMARCPassRateByDomain(ctx, "", "example.com", time.Time{})
	if err != nil {
		t.Fatalf("pass rate: %v", err)
	}
	if pr.TotalCount != 3 {
		t.Errorf("total = %d, want 3", pr.TotalCount)
	}
	if pr.PassCount != 2 {
		t.Errorf("pass = %d, want 2", pr.PassCount)
	}
	if pr.FailCount != 1 {
		t.Errorf("fail = %d, want 1", pr.FailCount)
	}
	// 2/3 ≈ 0.6667 — float compare with a small epsilon.
	if math.Abs(pr.PassRate-2.0/3.0) > 1e-9 {
		t.Errorf("pass rate = %v, want ~%v", pr.PassRate, 2.0/3.0)
	}
}

func TestDMARCReports_SeparatesRelayHealthFromOtherSources(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC()
	id, err := s.InsertDMARCReport(context.Background(), DMARCReportRow{
		ReportID:  "google.com:member-example-shape",
		OrgName:   "google.com",
		Domain:    "member.example.com",
		DateBegin: now.Add(-time.Hour),
		DateEnd:   now,
		Records: []DMARCRecordRow{
			{SourceIP: "198.51.100.77", Count: 43, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "203.0.113.67", Count: 29, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "203.0.113.78", Count: 8, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
		},
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	// Configure after ingestion to pin query-time classification: historical
	// rows must not require a destructive backfill when relay IPs change.
	if err := s.SetDMARCRelaySourceIPs([]string{"198.51.100.77"}); err != nil {
		t.Fatalf("configure relay IP: %v", err)
	}

	direct, err := s.DMARCPassRateByDomain(context.Background(), "", "member.example.com", time.Time{})
	if err != nil {
		t.Fatalf("direct rate: %v", err)
	}
	if direct.TotalCount != 43 || direct.PassCount != 43 || direct.FailCount != 0 || direct.PassRate != 1 {
		t.Errorf("direct rate = %+v, want 43/43", direct)
	}
	other, err := s.DMARCOtherSourcePassRateByDomain(context.Background(), "member.example.com", time.Time{})
	if err != nil {
		t.Fatalf("other rate: %v", err)
	}
	if other.TotalCount != 37 || other.PassCount != 29 || other.FailCount != 8 {
		t.Errorf("other rate = %+v, want total=37 pass=29 fail=8", other)
	}
	otherTotal, otherPass, err := s.DMARCOtherSourceAggregateTotals(context.Background(), time.Time{})
	if err != nil {
		t.Fatalf("other aggregate totals: %v", err)
	}
	if otherTotal != 37 || otherPass != 29 {
		t.Errorf("other aggregate totals = %d/%d, want 37/29", otherTotal, otherPass)
	}
	health, err := s.GetDMARCHealth(context.Background(), "did:plc:member-example", "member.example.com")
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	if health.Rate7d.TotalCount != 43 || health.Rate7d.FailCount != 0 ||
		health.OtherRate7d.TotalCount != 37 || health.OtherRate7d.FailCount != 8 {
		t.Errorf("health split = direct %+v other %+v", health.Rate7d, health.OtherRate7d)
	}

	report, err := s.GetDMARCReport(context.Background(), id)
	if err != nil {
		t.Fatalf("get report: %v", err)
	}
	if report.Records[0].SourceClass != DMARCSourceClassRelay ||
		report.Records[1].SourceClass != DMARCSourceClassOther ||
		report.Records[2].SourceClass != DMARCSourceClassOther {
		t.Errorf("source classes = %q, %q, %q", report.Records[0].SourceClass, report.Records[1].SourceClass, report.Records[2].SourceClass)
	}
}

func TestDMARCReports_EmptyRelayConfigFailsClosed(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC()
	if _, err := s.InsertDMARCReport(context.Background(), DMARCReportRow{
		ReportID: "google.com:no-relay-config", OrgName: "google.com", Domain: "example.com",
		DateBegin: now.Add(-time.Hour), DateEnd: now,
		Records: []DMARCRecordRow{{SourceIP: "203.0.113.50", Count: 60, Disposition: "reject", DKIMResult: "fail", SPFResult: "fail"}},
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	direct, err := s.DMARCPassRateByDomain(context.Background(), "", "example.com", time.Time{})
	if err != nil {
		t.Fatalf("direct rate: %v", err)
	}
	if direct.TotalCount != 0 || direct.FailCount != 0 {
		t.Errorf("unconfigured direct rate = %+v, want zero", direct)
	}
	other, err := s.DMARCOtherSourcePassRateByDomain(context.Background(), "example.com", time.Time{})
	if err != nil {
		t.Fatalf("other rate: %v", err)
	}
	if other.TotalCount != 60 || other.FailCount != 60 {
		t.Errorf("unconfigured other rate = %+v, want 60 failing", other)
	}
}

func TestDMARCReports_CanonicalIPClassificationMatchesAggregateAndDetail(t *testing.T) {
	s, err := newLegacyTestStore(t, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.SetDMARCRelaySourceIPs([]string{"192.0.2.44", "2001:db8::1"}); err != nil {
		t.Fatalf("configure relay IPs: %v", err)
	}
	now := time.Now().UTC()
	id, err := s.InsertDMARCReport(context.Background(), DMARCReportRow{
		ReportID: "google.com:canonical-ip", OrgName: "google.com", Domain: "example.com",
		DateBegin: now.Add(-time.Hour), DateEnd: now,
		Records: []DMARCRecordRow{
			{SourceIP: "::FFFF:192.0.2.44", Count: 4, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "2001:0DB8:0:0:0:0:0:1", Count: 6, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		},
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	direct, err := s.DMARCPassRateByDomain(context.Background(), "", "example.com", time.Time{})
	if err != nil {
		t.Fatalf("direct rate: %v", err)
	}
	if direct.TotalCount != 10 || direct.PassCount != 10 {
		t.Errorf("canonical direct rate = %+v, want 10/10", direct)
	}
	report, err := s.GetDMARCReport(context.Background(), id)
	if err != nil {
		t.Fatalf("get report: %v", err)
	}
	for i, rec := range report.Records {
		if rec.SourceClass != DMARCSourceClassRelay {
			t.Errorf("record %d source class = %q, want %q", i, rec.SourceClass, DMARCSourceClassRelay)
		}
	}
}

func TestDMARCReports_PassRateAllDomains_GroupsCorrectly(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()

	mustInsert := func(reportID, domain string, recs []DMARCRecordRow) {
		t.Helper()
		_, err := s.InsertDMARCReport(ctx, DMARCReportRow{
			ReportID:  reportID,
			OrgName:   "google.com",
			Domain:    domain,
			DateBegin: time.Now().UTC().Add(-time.Hour),
			DateEnd:   time.Now().UTC(),
			Records:   recs,
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	mustInsert("g:all-1", "alpha.example", []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 4, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		{SourceIP: "192.0.2.2", Count: 1, Disposition: "reject", DKIMResult: "fail", SPFResult: "fail"},
	})
	mustInsert("g:all-2", "beta.example", []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		{SourceIP: "192.0.2.2", Count: 3, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
	})

	// DMARCWorstDomains is worst-first (lowest pass-rate). beta (1/4 = .25) must
	// come before alpha (4/5 = .8). minRecords=0 keeps both; limit caps the set.
	rates, err := s.DMARCWorstDomains(ctx, time.Time{}, 0, 50)
	if err != nil {
		t.Fatalf("worst domains: %v", err)
	}
	if len(rates) != 2 {
		t.Fatalf("got %d, want 2", len(rates))
	}
	if rates[0].Domain != "beta.example" || rates[0].PassCount != 1 || rates[0].TotalCount != 4 {
		t.Errorf("worst (beta) = %+v", rates[0])
	}
	if rates[1].Domain != "alpha.example" || rates[1].PassCount != 4 || rates[1].TotalCount != 5 {
		t.Errorf("next (alpha) = %+v", rates[1])
	}

	// minRecords drops statistically-meaningless domains: with a threshold above
	// beta's 4 records, only alpha (5) survives.
	sig, err := s.DMARCWorstDomains(ctx, time.Time{}, 5, 50)
	if err != nil {
		t.Fatalf("worst domains (minRecords): %v", err)
	}
	if len(sig) != 1 || sig[0].Domain != "alpha.example" {
		t.Errorf("minRecords=5 → %+v, want [alpha]", sig)
	}

	// Stat-card totals span ALL domains regardless of the table cap: total 9, pass 5.
	total, pass, err := s.DMARCAggregateTotals(ctx, time.Time{})
	if err != nil {
		t.Fatalf("aggregate totals: %v", err)
	}
	if total != 9 || pass != 5 {
		t.Errorf("aggregate = total %d pass %d, want 9/5", total, pass)
	}
}

func TestDMARCReports_DailyCounts_Buckets(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()

	day1 := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 5, 11, 12, 0, 0, 0, time.UTC)
	day3 := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)

	mustInsert := func(reportID string, begin time.Time, recs []DMARCRecordRow) {
		t.Helper()
		_, err := s.InsertDMARCReport(ctx, DMARCReportRow{
			ReportID:  reportID,
			OrgName:   "google.com",
			Domain:    "example.com",
			DateBegin: begin,
			DateEnd:   begin.Add(24 * time.Hour),
			Records:   recs,
		})
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	mustInsert("g:d1", day1, []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 5, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		{SourceIP: "192.0.2.2", Count: 1, Disposition: "reject", DKIMResult: "fail", SPFResult: "fail"},
	})
	mustInsert("g:d2", day2, []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 2, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
	})
	mustInsert("g:d3", day3, []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 3, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
	})

	// days=10000 forces the cutoff far enough back to include all 3.
	counts, err := s.DMARCDailyCounts(ctx, "example.com", 10000)
	if err != nil {
		t.Fatalf("daily counts: %v", err)
	}
	if len(counts) != 3 {
		t.Fatalf("buckets = %d, want 3", len(counts))
	}
	if counts[0].Date != "2026-05-10" || counts[0].PassCount != 5 || counts[0].FailCount != 1 {
		t.Errorf("day1 = %+v", counts[0])
	}
	if counts[1].Date != "2026-05-11" || counts[1].PassCount != 2 || counts[1].FailCount != 0 {
		t.Errorf("day2 = %+v", counts[1])
	}
	if counts[2].Date != "2026-05-12" || counts[2].PassCount != 0 || counts[2].FailCount != 3 {
		t.Errorf("day3 = %+v", counts[2])
	}
}

func TestDMARCReports_GetDMARCHealth_Composes(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Report 1: inside the 7-day window. 3 records (2 pass, 1 fail).
	if _, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID:      "google.com:health-recent",
		OrgName:       "google.com",
		ReporterEmail: "noreply-dmarc-support@google.com",
		Domain:        "example.com",
		Policy:        "quarantine",
		DateBegin:     now.Add(-2 * 24 * time.Hour),
		DateEnd:       now.Add(-1 * 24 * time.Hour),
		Records: []DMARCRecordRow{
			{SourceIP: "1.1.1.1", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "1.1.1.2", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "1.1.1.3", Count: 1, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail"},
		},
	}); err != nil {
		t.Fatalf("insert recent: %v", err)
	}

	// Report 2: inside the 30-day window but outside 7-day. 2 passing records.
	if _, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID:      "yahoo.com:health-older",
		OrgName:       "yahoo.com",
		ReporterEmail: "dmarchelp@yahoo.com",
		Domain:        "example.com",
		Policy:        "reject",
		DateBegin:     now.Add(-20 * 24 * time.Hour),
		DateEnd:       now.Add(-19 * 24 * time.Hour),
		Records: []DMARCRecordRow{
			{SourceIP: "2.2.2.1", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
			{SourceIP: "2.2.2.2", Count: 1, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		},
	}); err != nil {
		t.Fatalf("insert older: %v", err)
	}

	// Noise: a different domain must not leak into example.com's health.
	if _, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID:  "google.com:health-otherdomain",
		OrgName:   "google.com",
		Domain:    "other.example",
		DateBegin: now.Add(-1 * 24 * time.Hour),
		DateEnd:   now,
		Records:   []DMARCRecordRow{{SourceIP: "9.9.9.9", Count: 5, Disposition: "reject", DKIMResult: "fail", SPFResult: "fail"}},
	}); err != nil {
		t.Fatalf("insert other domain: %v", err)
	}

	h, err := s.GetDMARCHealth(ctx, "did:plc:example", "example.com")
	if err != nil {
		t.Fatalf("GetDMARCHealth: %v", err)
	}
	if h == nil {
		t.Fatal("GetDMARCHealth returned nil")
	}

	// 7-day window sees only report 1: 3 total, 2 pass, 1 fail.
	if h.Rate7d.TotalCount != 3 || h.Rate7d.PassCount != 2 || h.Rate7d.FailCount != 1 {
		t.Errorf("rate7d = %+v, want total=3 pass=2 fail=1", h.Rate7d)
	}
	// 30-day window sees both reports: 5 total, 4 pass, 1 fail.
	if h.Rate30d.TotalCount != 5 || h.Rate30d.PassCount != 4 || h.Rate30d.FailCount != 1 {
		t.Errorf("rate30d = %+v, want total=5 pass=4 fail=1", h.Rate30d)
	}
	if math.Abs(h.Rate30d.PassRate-4.0/5.0) > 1e-9 {
		t.Errorf("rate30d.PassRate = %v, want 0.8", h.Rate30d.PassRate)
	}

	// Recent reporters: both example.com reports, never other.example.
	if len(h.RecentReports) != 2 {
		t.Fatalf("recentReports len = %d, want 2 (%+v)", len(h.RecentReports), h.RecentReports)
	}
	for _, r := range h.RecentReports {
		if r.OrgName != "google.com" && r.OrgName != "yahoo.com" {
			t.Errorf("unexpected reporter org %q (leaked another domain?)", r.OrgName)
		}
	}
	// Daily trend is non-nil and carries both reporting days.
	if h.DailyCounts == nil {
		t.Error("DailyCounts is nil, want non-nil slice")
	}
}

func TestDMARCReports_GetDMARCHealth_EmptyNeverNil(t *testing.T) {
	s := newDMARCStore(t)
	h, err := s.GetDMARCHealth(context.Background(), "did:plc:nobody", "quiet.example")
	if err != nil {
		t.Fatalf("GetDMARCHealth: %v", err)
	}
	if h == nil {
		t.Fatal("GetDMARCHealth returned nil for a domain with no reports")
	}
	if h.Rate7d.TotalCount != 0 || h.Rate30d.TotalCount != 0 {
		t.Errorf("expected zero counts, got 7d=%+v 30d=%+v", h.Rate7d, h.Rate30d)
	}
	// Slices must be non-nil so the JSON twin never serialises `null`.
	if h.DailyCounts == nil {
		t.Error("DailyCounts is nil, want empty slice")
	}
	if h.RecentReports == nil {
		t.Error("RecentReports is nil, want empty slice")
	}
}

func TestGetDMARCReport_RecordsSortedByCount(t *testing.T) {
	s := newDMARCStore(t)
	id := seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.Records = []DMARCRecordRow{
			{SourceIP: "1.1.1.1", Count: 10, Disposition: "none", DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
			{SourceIP: "2.2.2.2", Count: 100, Disposition: "none", DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
			{SourceIP: "3.3.3.3", Count: 50, Disposition: "none", DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
		}
	})
	got, err := s.GetDMARCReport(context.Background(), id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil || len(got.Records) != 3 {
		t.Fatalf("records = %v, want 3", got)
	}
	if got.Records[0].Count != 100 || got.Records[1].Count != 50 || got.Records[2].Count != 10 {
		t.Errorf("not count-DESC: %d, %d, %d (want 100, 50, 10)",
			got.Records[0].Count, got.Records[1].Count, got.Records[2].Count)
	}
}

// Missing and unowned reports must be indistinguishable to prevent
// report and domain ownership enumeration.
func TestGetDMARCReportForMember_OwnershipGate(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()

	const owner = "did:plc:owner"
	const other = "did:plc:other"
	const ownedDomain = "example.com"
	const otherDomain = "other.test"

	// Two members, each owning one domain.
	for _, d := range []struct{ did, domain string }{
		{owner, ownedDomain},
		{other, otherDomain},
	} {
		if err := s.InsertMember(ctx, &Member{DID: d.did, Status: StatusActive}); err != nil {
			t.Fatalf("InsertMember(%s): %v", d.did, err)
		}
		if err := s.InsertMemberDomain(ctx, &MemberDomain{
			DID:          d.did,
			Domain:       d.domain,
			APIKeyHash:   []byte("keyhash"),
			DKIMRSAPriv:  []byte("rsa"),
			DKIMEdPriv:   []byte("ed"),
			DKIMSelector: "sel",
		}); err != nil {
			t.Fatalf("InsertMemberDomain(%s): %v", d.domain, err)
		}
	}

	// A report that belongs to ownedDomain.
	ownedReportID, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID: "google.com:owned",
		OrgName:  "google.com",
		Domain:   ownedDomain,
		Policy:   "quarantine",
		Records: []DMARCRecordRow{
			{SourceIP: "203.0.113.1", Count: 5, Disposition: "none", DKIMResult: "pass", SPFResult: "fail"},
		},
	})
	if err != nil {
		t.Fatalf("insert owned report: %v", err)
	}

	// A report that belongs to otherDomain.
	otherReportID, err := s.InsertDMARCReport(ctx, DMARCReportRow{
		ReportID: "google.com:other",
		OrgName:  "google.com",
		Domain:   otherDomain,
		Policy:   "reject",
		Records: []DMARCRecordRow{
			{SourceIP: "198.51.100.1", Count: 2, Disposition: "reject", DKIMResult: "fail", SPFResult: "fail"},
		},
	})
	if err != nil {
		t.Fatalf("insert other report: %v", err)
	}

	// (1) Happy path: owner owns the domain AND the report's domain
	// matches → returns the report with records.
	got, err := s.GetDMARCReportForMember(ctx, owner, ownedDomain, ownedReportID)
	if err != nil {
		t.Fatalf("owner happy path: %v", err)
	}
	if got == nil {
		t.Fatal("owner happy path: got nil, want the report")
	}
	if got.Domain != ownedDomain {
		t.Errorf("owner happy path: Domain = %q, want %q", got.Domain, ownedDomain)
	}
	if len(got.Records) != 1 {
		t.Errorf("owner happy path: records = %d, want 1", len(got.Records))
	}

	// (2) Not the owner: `other` asks for the owned report under
	// ownedDomain (which `other` does NOT own). (nil, nil) — never the
	// report, never an error.
	got, err = s.GetDMARCReportForMember(ctx, other, ownedDomain, ownedReportID)
	if err != nil {
		t.Fatalf("not-owner: err = %v, want nil (ownership failure is not an error)", err)
	}
	if got != nil {
		t.Fatalf("not-owner: got report %v, want nil (a non-owner must not see the report)", got)
	}

	// (3) Report-domain mismatch: owner owns ownedDomain, but asks for
	// the otherDomain report under ownedDomain. The report's domain !=
	// path domain → (nil, nil).
	got, err = s.GetDMARCReportForMember(ctx, owner, ownedDomain, otherReportID)
	if err != nil {
		t.Fatalf("domain-mismatch: err = %v, want nil", err)
	}
	if got != nil {
		t.Fatalf("domain-mismatch: got report %v, want nil (report domain != path domain)", got)
	}

	// (4) Cross-member: `other` asks for `owner`'s report under
	// ownedDomain. Not the owner → (nil, nil). Same sentinel as (2),
	// proving the surface is indistinguishable from "no such report."
	got, err = s.GetDMARCReportForMember(ctx, other, ownedDomain, ownedReportID)
	if err != nil {
		t.Fatalf("cross-member: err = %v, want nil", err)
	}
	if got != nil {
		t.Fatalf("cross-member: got report %v, want nil", got)
	}

	// (5) No such report: a report id that doesn't exist → (nil, nil).
	got, err = s.GetDMARCReportForMember(ctx, owner, ownedDomain, 999999)
	if err != nil {
		t.Fatalf("no-such-report: err = %v, want nil", err)
	}
	if got != nil {
		t.Fatalf("no-such-report: got report %v, want nil", got)
	}

	// (6) Domain not registered at all: owner asks under a domain no
	// member owns → (nil, nil) (the member_domains lookup yields no row).
	got, err = s.GetDMARCReportForMember(ctx, owner, "unregistered.test", ownedReportID)
	if err != nil {
		t.Fatalf("unregistered-domain: err = %v, want nil", err)
	}
	if got != nil {
		t.Fatalf("unregistered-domain: got report %v, want nil", got)
	}
}
