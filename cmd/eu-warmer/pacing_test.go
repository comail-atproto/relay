// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"
)

func day0() time.Time { return time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC) }

func TestMaxPerDay_RampCurve(t *testing.T) {
	cases := []struct {
		day  int
		want int
	}{
		{-5, 1}, // clamped to day 0
		{0, 1},
		{1, 1},
		{2, 1},
		{3, 2},
		{5, 2},
		{6, 3},
		{30, 3}, // beyond table → last entry, still capped at 3
		{365, 3},
	}
	for _, c := range cases {
		if got := maxPerDay(c.day); got != c.want {
			t.Errorf("maxPerDay(%d) = %d, want %d", c.day, got, c.want)
		}
	}
	// Hard requirement: the ramp NEVER exceeds 3/day (very low volume).
	for d := 0; d < 400; d++ {
		if maxPerDay(d) > 3 {
			t.Fatalf("maxPerDay(%d) = %d exceeds the 3/day ceiling", d, maxPerDay(d))
		}
	}
}

func TestEvaluate_FirstSendOnFreshState(t *testing.T) {
	start := day0()
	now := start
	dec := evaluate(warmState{}, start, 8*time.Hour, now)
	if !dec.Send {
		t.Fatalf("fresh state on day 0 should be eligible, got: %s", dec.Reason)
	}
}

func TestEvaluate_MinIntervalBlocksBurst(t *testing.T) {
	start := day0()
	// Sent 1 minute ago; min interval is 8h → must NOT send (boot-burst guard).
	now := start.Add(2 * time.Hour)
	s := warmState{LastSentUnix: now.Add(-1 * time.Minute).Unix(), SentToday: 1, DayStartUnix: now.Truncate(24 * time.Hour).Unix()}
	dec := evaluate(s, start, 8*time.Hour, now)
	if dec.Send {
		t.Fatal("should NOT send within min interval (this is the boot/restart burst guard)")
	}
	if dec.NextEligib.Before(now) {
		t.Error("NextEligib should be in the future when interval-blocked")
	}
}

func TestEvaluate_MinIntervalElapsedAllowsSend(t *testing.T) {
	start := day0()
	now := start.Add(48 * time.Hour) // day 2 → cap 1
	// Last send was 9h ago (interval 8h elapsed) and nothing sent yet this day.
	s := warmState{
		LastSentUnix: now.Add(-9 * time.Hour).Unix(),
		SentToday:    0,
		DayStartUnix: now.Truncate(24 * time.Hour).Unix(),
	}
	dec := evaluate(s, start, 8*time.Hour, now)
	if !dec.Send {
		t.Fatalf("interval elapsed + under cap should send, got: %s", dec.Reason)
	}
}

func TestEvaluate_DailyCapBlocks(t *testing.T) {
	start := day0()
	now := start // day 0 → cap 1
	// Already sent 1 today, last send long ago (interval not the blocker).
	s := warmState{
		LastSentUnix: now.Add(-20 * time.Hour).Unix(),
		SentToday:    1,
		DayStartUnix: now.Truncate(24 * time.Hour).Unix(),
	}
	dec := evaluate(s, start, 8*time.Hour, now)
	if dec.Send {
		t.Fatal("should NOT send once daily ramp cap is reached")
	}
	// Next eligible should be next UTC midnight.
	wantNext := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if !dec.NextEligib.Equal(wantNext) {
		t.Errorf("NextEligib = %s, want next UTC day %s", dec.NextEligib, wantNext)
	}
}

func TestRollDay_ResetsCounterOnNewUTCDay(t *testing.T) {
	start := day0()
	yesterday := start
	s := warmState{SentToday: 3, DayStartUnix: yesterday.Truncate(24 * time.Hour).Unix()}
	// A full day later, the counter must reset to 0.
	next := start.Add(24 * time.Hour)
	rolled := rollDay(s, next)
	if rolled.SentToday != 0 {
		t.Errorf("SentToday after day roll = %d, want 0", rolled.SentToday)
	}
	if rolled.DayStartUnix != next.Truncate(24*time.Hour).Unix() {
		t.Error("DayStart not advanced to the new day")
	}
}

func TestRecordSend_AdvancesCounters(t *testing.T) {
	now := day0()
	s := recordSend(warmState{}, now)
	if s.TotalSent != 1 || s.SentToday != 1 {
		t.Errorf("after one send: total=%d today=%d, want 1/1", s.TotalSent, s.SentToday)
	}
	if s.LastSentUnix != now.Unix() {
		t.Error("LastSentUnix not set to now")
	}
	s2 := recordSend(s, now.Add(9*time.Hour))
	if s2.TotalSent != 2 || s2.SentToday != 2 {
		t.Errorf("after two sends same day: total=%d today=%d, want 2/2", s2.TotalSent, s2.SentToday)
	}
}

func TestStatePersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	// Missing file → zero state, no error.
	if s := mustLoadState(t, dir); s.TotalSent != 0 || s.LastSentUnix != 0 {
		t.Errorf("missing state should load zero, got %+v", s)
	}
	want := warmState{LastSentUnix: 1750000000, SentToday: 2, DayStartUnix: 1749999000, TotalSent: 7}
	if err := saveState(dir, want); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	got := mustLoadState(t, dir)
	if got != want {
		t.Errorf("round-trip mismatch: got %+v want %+v", got, want)
	}
}

func mustLoadState(t *testing.T, dir string) warmState {
	t.Helper()
	s, _, err := loadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
