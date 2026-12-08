// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSendRateCountsWindowRollover(t *testing.T) {
	s := testStore(t)
	at := time.Date(2026, 11, 28, 22, 59, 59, 0, time.FixedZone("test", -5*60*60))
	if err := s.CheckAndIncrementSendRates(t.Context(), "member", "one.example", 3, 20, 100, 100, 1000, at); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndIncrementSendRates(t.Context(), "member", "two.example", 4, 20, 100, 100, 1000, at); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Time
		want SendRateCounts
	}{
		{at, SendRateCounts{Hourly: 7, Daily: 7, DomainHourly: 3, DomainDaily: 3}},
		{at.Add(time.Second), SendRateCounts{Daily: 7, DomainDaily: 3}},
		{at.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour), SendRateCounts{}},
	} {
		got, err := s.GetSendRateCounts(t.Context(), "member", "one.example", tc.at)
		if err != nil || got != tc.want {
			t.Fatalf("at=%s counts=%+v want=%+v err=%v", tc.at, got, tc.want, err)
		}
	}
}

func TestSendRatesStorageFailureRollsBackAllWindows(t *testing.T) {
	s := testStore(t)
	at := time.Date(2020, 1, 1, 23, 59, 59, 0, time.UTC)
	// Fail after the domain and account hourly writes have succeeded.
	if _, err := s.db.Exec(`CREATE TRIGGER reject_daily_rate BEFORE INSERT ON rate_counters
		WHEN NEW.window_type = 'daily' BEGIN SELECT RAISE(ABORT, 'test storage failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckAndIncrementSendRates(t.Context(), "did:plc:rates", "a.example", 2, 10, 10, 10, 10, at); err == nil {
		t.Fatal("storage failure allowed the batch")
	}
	for _, table := range []string{"rate_counters", "domain_rate_counters"} {
		var count int
		if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("%s kept %d rows after a failed transaction", table, count)
		}
	}
}

func TestSendRatesConcurrentDomainsShareAccountBudget(t *testing.T) {
	s := testStore(t)
	s.db.SetMaxOpenConns(8)
	at := time.Date(2020, 1, 1, 23, 59, 59, 0, time.UTC)
	results := make(chan error, 12)
	for i := range 12 {
		go func() {
			// Separate Store values must still share the database's transaction
			// boundary. An application mutex cannot provide this guarantee.
			other := &Store{db: s.db}
			results <- other.CheckAndIncrementSendRates(t.Context(), "did:plc:rates",
				fmt.Sprintf("%d.example", i), 2, 100, 100, 100, 10, at)
		}()
	}
	accepted := 0
	for range 12 {
		err := <-results
		if err == nil {
			accepted++
			continue
		}
		var exceeded *RateLimitExceeded
		if !errors.As(err, &exceeded) || exceeded.Domain != "" || exceeded.WindowType != WindowDaily || exceeded.Current != 10 {
			t.Errorf("unexpected rejection: %v", err)
		}
	}
	if accepted != 5 {
		t.Errorf("accepted %d two-recipient batches, want 5", accepted)
	}
	for _, window := range []struct {
		kind  string
		start time.Time
	}{{WindowHourly, at.Truncate(time.Hour)}, {WindowDaily, at.Truncate(24 * time.Hour)}} {
		count, err := s.GetRateCount(t.Context(), "did:plc:rates", window.kind, window.start)
		if err != nil {
			t.Fatal(err)
		}
		if count != 10 {
			t.Errorf("%s count = %d, want 10", window.kind, count)
		}
	}
	var domainCount int
	if err := s.db.QueryRow("SELECT SUM(count) FROM domain_rate_counters WHERE window_type = ?", WindowHourly).Scan(&domainCount); err != nil {
		t.Fatal(err)
	}
	if domainCount != 10 {
		t.Errorf("domain hourly total = %d, want 10", domainCount)
	}
}

func TestRefundSendRatesKeepsOtherRecipientsAndWindows(t *testing.T) {
	s := testStore(t)
	old := time.Date(2020, 1, 1, 23, 59, 59, 0, time.UTC)
	next := old.Add(2 * time.Second)
	for _, charge := range []struct {
		at    time.Time
		count int
	}{{old, 2}, {next, 1}} {
		if err := s.CheckAndIncrementSendRates(t.Context(), "did:plc:rates", "a.example", charge.count, 10, 10, 10, 10, charge.at); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RefundSendRates(t.Context(), "did:plc:rates", "a.example", old); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{old, next} {
		for _, window := range []struct {
			kind  string
			start time.Time
		}{{WindowHourly, at.Truncate(time.Hour)}, {WindowDaily, at.Truncate(24 * time.Hour)}} {
			account, err := s.GetRateCount(t.Context(), "did:plc:rates", window.kind, window.start)
			if err != nil {
				t.Fatal(err)
			}
			domain, err := s.GetDomainRateCount(t.Context(), "did:plc:rates", "a.example", window.kind, window.start)
			if err != nil {
				t.Fatal(err)
			}
			if account != 1 || domain != 1 {
				t.Errorf("%v %s account=%d domain=%d, want one", at, window.kind, account, domain)
			}
		}
	}
}

func TestRefundSendRatesRollsBackOnInsufficientCounter(t *testing.T) {
	s := testStore(t)
	at := time.Date(2020, 1, 1, 23, 59, 59, 0, time.UTC)
	if err := s.CheckAndIncrementSendRates(t.Context(), "did:plc:rates", "a.example", 1, 10, 10, 10, 10, at); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE rate_counters SET count=0 WHERE window_type=?`, WindowDaily); err != nil {
		t.Fatal(err)
	}
	if err := s.RefundSendRates(t.Context(), "did:plc:rates", "a.example", at); err == nil {
		t.Fatal("refund accepted insufficient counter")
	}
	for _, window := range []struct {
		kind  string
		start time.Time
	}{{WindowHourly, at.Truncate(time.Hour)}, {WindowDaily, at.Truncate(24 * time.Hour)}} {
		count, err := s.GetDomainRateCount(t.Context(), "did:plc:rates", "a.example", window.kind, window.start)
		if err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("%s domain count=%d, want one", window.kind, count)
		}
	}
	count, err := s.GetRateCount(t.Context(), "did:plc:rates", WindowHourly, at.Truncate(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Errorf("hourly account count=%d, want one", count)
	}
}
