// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func TestDMARCFailWithNoEnforcementIsFailure(t *testing.T) {
	s := newDMARCStore(t)
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.Records = []DMARCRecordRow{{SourceIP: "192.0.2.1", Count: 100, Disposition: "none", DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "example.com"}}
	})
	got, err := s.DMARCPassRateByDomain(context.Background(), "", "example.com", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got.PassCount != 0 || got.FailCount != 100 {
		t.Fatalf("100 authentication failures counted as passes: %+v", got)
	}
}

func TestDMARCCurrentDispositionPassIsSuccess(t *testing.T) {
	s := newDMARCStore(t)
	seedDMARCReport(t, s, func(r *DMARCReportRow) {
		r.Records = []DMARCRecordRow{{SourceIP: "192.0.2.1", Count: 100, Disposition: "pass", DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"}}
	})
	got, err := s.DMARCPassRateByDomain(context.Background(), "", "example.com", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got.PassCount != 100 || got.FailCount != 0 {
		t.Fatalf("RFC 9990 passes counted as failures: %+v", got)
	}
}

func TestDMARCAlignedOutcomesAcrossHealthQueries(t *testing.T) {
	s := newDMARCStore(t)
	ctx := context.Background()
	records := []DMARCRecordRow{
		{SourceIP: "192.0.2.1", Count: 11, Disposition: "none", DKIMResult: "fail", SPFResult: "fail"},
		{SourceIP: "192.0.2.1", Count: 7, Disposition: "pass", DKIMResult: "pass", SPFResult: "fail"},
		{SourceIP: "192.0.2.1", Count: 5, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "pass"},
		{SourceIP: "192.0.2.1", Count: 3, Disposition: "none", DKIMResult: "pass", SPFResult: "pass"},
		{SourceIP: "192.0.2.1", Count: 2, Disposition: "none"},
	}
	seedDMARCReport(t, s, func(r *DMARCReportRow) { r.Records = records })
	for _, relay := range []bool{true, false} {
		if !relay {
			if err := s.SetDMARCRelaySourceIPs([]string{"203.0.113.44"}); err != nil {
				t.Fatal(err)
			}
		}
		rate, err := s.dmarcPassRateByDomain(ctx, "example.com", time.Time{}, relay)
		if err != nil || rate.TotalCount != 28 || rate.PassCount != 15 || rate.FailCount != 13 {
			t.Fatalf("rate: %+v %v", rate, err)
		}
		total, pass, err := s.dmarcAggregateTotals(ctx, time.Time{}, relay)
		if err != nil || total != 28 || pass != 15 {
			t.Fatalf("totals: %d/%d %v", pass, total, err)
		}
	}
	if err := s.SetDMARCRelaySourceIPs([]string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListDMARCReports(ctx, DMARCReportFilter{Domain: "example.com"})
	if err != nil || len(list) != 1 || list[0].AggPassCount != 15 {
		t.Fatalf("list: %+v %v", list, err)
	}
	worst, err := s.DMARCWorstDomains(ctx, time.Time{}, 1, 10)
	if err != nil || len(worst) != 1 || worst[0].PassCount != 15 {
		t.Fatalf("worst: %+v %v", worst, err)
	}
	for _, domain := range []string{"", "example.com"} {
		days, err := s.DMARCDailyCounts(ctx, domain, 30)
		if err != nil || len(days) != 1 || days[0].PassCount != 15 || days[0].FailCount != 13 {
			t.Fatalf("daily: %+v %v", days, err)
		}
	}
}
