// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// stateFilename holds pacing state across restarts. evaluate applies the
// minimum interval and daily cap even when the warmer is invoked manually.
const stateFilename = "warmup-state.json"

// warmState is the persisted pacing ledger. SentToday + DayStart implement the
// per-UTC-day cap; LastSentUnix implements min-interval spacing; TotalSent is a
// monotonic counter used to vary content and the subject marker.
type warmState struct {
	LastSentUnix         int64  `json:"last_sent_unix"`
	SentToday            int    `json:"sent_today"`
	DayStartUnix         int64  `json:"day_start_unix"`
	TotalSent            int    `json:"total_sent"`
	RampStartUnix        int64  `json:"ramp_start_unix,omitempty"`
	LastSuccessUnix      int64  `json:"last_success_unix,omitempty"`
	Pending              bool   `json:"pending,omitempty"`
	PauseReason          string `json:"pause_reason,omitempty"`
	ConsecutiveDeferrals int    `json:"consecutive_deferrals,omitempty"`
}

const idleRampReset = 7 * 24 * time.Hour

func rampStart(s warmState, configured, now time.Time) time.Time {
	if s.LastSentUnix == 0 || now.Sub(time.Unix(s.LastSentUnix, 0)) >= idleRampReset {
		return now.UTC().Truncate(24 * time.Hour)
	}
	if s.RampStartUnix > 0 {
		return time.Unix(s.RampStartUnix, 0).UTC()
	}
	return configured
}

// rampSchedule limits daily attempts to one initially, then two, then three.
// Days beyond the table use the last entry.
var rampSchedule = []int{
	1, // day 0
	1, // day 1
	1, // day 2
	2, // day 3
	2, // day 4
	2, // day 5
	3, // day 6+
}

// maxPerDay returns the ramp ceiling for the given day-offset since start.
func maxPerDay(daysSinceStart int) int {
	if daysSinceStart < 0 {
		daysSinceStart = 0
	}
	if daysSinceStart >= len(rampSchedule) {
		return rampSchedule[len(rampSchedule)-1]
	}
	return rampSchedule[daysSinceStart]
}

// daysSince returns the whole-day offset between start and now (both UTC).
func daysSince(start, now time.Time) int {
	return int(now.UTC().Truncate(24*time.Hour).Sub(start.UTC().Truncate(24*time.Hour)) / (24 * time.Hour))
}

// rollDay resets the per-day counter when now is a different UTC day than the
// recorded DayStart. Returns the (possibly reset) state. Pure — no I/O.
func rollDay(s warmState, now time.Time) warmState {
	today := now.UTC().Truncate(24 * time.Hour)
	if s.DayStartUnix == 0 || time.Unix(s.DayStartUnix, 0).UTC().Truncate(24*time.Hour).Before(today) {
		s.DayStartUnix = today.Unix()
		s.SentToday = 0
	}
	return s
}

// sendDecision is the result of evaluating the pacing gates for one invocation.
type sendDecision struct {
	Send       bool
	Reason     string // human-readable gate explanation (logged)
	MaxToday   int    // ramp ceiling in effect
	SentToday  int    // count already sent today (after day-roll)
	NextEligib time.Time
}

// evaluate enforces minimum spacing and the daily ramp cap using persisted
// state. The systemd timer supplies jitter through RandomizedDelaySec.
func evaluate(s warmState, start time.Time, minInterval time.Duration, now time.Time) sendDecision {
	s = rollDay(s, now)
	day := daysSince(start, now)
	maxToday := maxPerDay(day)

	d := sendDecision{MaxToday: maxToday, SentToday: s.SentToday}

	if s.SentToday >= maxToday {
		d.Send = false
		d.Reason = fmt.Sprintf("daily cap reached (sent=%d max=%d day=%d)", s.SentToday, maxToday, day)
		// Next eligibility is the start of the next UTC day.
		d.NextEligib = now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		return d
	}

	// A restarted process must wait out any remaining minimum interval.
	if s.LastSentUnix > 0 {
		last := time.Unix(s.LastSentUnix, 0)
		elapsed := now.Sub(last)
		if elapsed < minInterval {
			d.Send = false
			d.Reason = fmt.Sprintf("min interval not elapsed (since_last=%s min=%s)", elapsed.Truncate(time.Second), minInterval)
			d.NextEligib = last.Add(minInterval)
			return d
		}
	}

	d.Send = true
	d.Reason = fmt.Sprintf("eligible (sent_today=%d max=%d day=%d)", s.SentToday, maxToday, day)
	return d
}

// recordSend reserves an attempt before SMTP, including attempts later deferred.
func recordSend(s warmState, now time.Time) warmState {
	s = rollDay(s, now)
	s.LastSentUnix = now.Unix()
	s.SentToday++
	s.TotalSent++
	return s
}

// Only a missing ledger may initialize. Damaged history must stop delivery.
func loadState(dir string) (warmState, bool, error) {
	path := filepath.Join(dir, stateFilename)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return warmState{}, false, nil
	}
	if err != nil {
		return warmState{}, true, fmt.Errorf("read pacing state: %w", err)
	}
	var s warmState
	if err := json.Unmarshal(b, &s); err != nil {
		return warmState{}, true, fmt.Errorf("parse pacing state: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return warmState{}, true, err
	}
	for _, field := range []string{"last_sent_unix", "sent_today", "day_start_unix", "total_sent"} {
		if value, ok := fields[field]; !ok || string(value) == "null" {
			return warmState{}, true, fmt.Errorf("pacing state is missing %s", field)
		}
	}
	for _, field := range []string{"pending", "pause_reason", "last_success_unix", "ramp_start_unix", "consecutive_deferrals"} {
		if value, ok := fields[field]; ok && string(value) == "null" {
			return warmState{}, true, fmt.Errorf("pacing state has null %s", field)
		}
	}
	if s.LastSentUnix < 0 || s.DayStartUnix < 0 || s.TotalSent < 0 || s.SentToday < 0 || s.SentToday > s.TotalSent || s.RampStartUnix < 0 || s.LastSuccessUnix < 0 || s.ConsecutiveDeferrals < 0 {
		return warmState{}, true, fmt.Errorf("pacing state has invalid counters or timestamps")
	}
	return s, true, nil
}

// Sync the reservation to disk before allowing an SMTP connection.
func saveState(dir string, s warmState) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir state dir: %w", err)
	}
	path := filepath.Join(dir, stateFilename)
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	f, err := os.CreateTemp(dir, ".warmup-state-")
	if err != nil {
		return fmt.Errorf("create state file: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("write state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync state: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("rename state: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

// Keep the lock inode stable across invocations, including interrupted initialization.
func lockState(dir string, readOnly bool) (*os.File, bool, error) {
	path := filepath.Join(dir, "warmup-state.lock")
	var f *os.File
	var err error
	if readOnly {
		f, err = os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, nil
		}
	} else {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, false, err
		}
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	}
	if err != nil {
		return nil, false, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, false, fmt.Errorf("warmer is already running or state cannot be locked: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return f, info.Size() == 0, nil
}

// An empty lock file means initialization has not completed. A nonempty marker
// is synced only after a ledger is durable, before SMTP can begin.
func markStateInitialized(dir string, lock *os.File) error {
	if _, err := lock.WriteAt([]byte("initialized\n"), 0); err != nil {
		return fmt.Errorf("write history marker: %w", err)
	}
	if err := lock.Sync(); err != nil {
		return fmt.Errorf("sync history marker: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

func saveLockedState(dir string, state warmState, lock *os.File) error {
	if err := saveState(dir, state); err != nil {
		return err
	}
	return markStateInitialized(dir, lock)
}

// Live operation and previews enforce the same history boundary. Previews use
// an existing lock without creating files or changing the initialization marker.
func openLedger(dir string, readOnly bool) (state warmState, lock *os.File, exists bool, err error) {
	var fresh bool
	lock, fresh, err = lockState(dir, readOnly)
	defer func() {
		if err != nil && lock != nil {
			_ = lock.Close()
			lock = nil
		}
	}()
	if err != nil {
		return
	}
	state, exists, err = loadState(dir)
	if err == nil && !exists && !fresh {
		err = fmt.Errorf("existing warmer history is missing")
	}
	if err == nil && exists && !readOnly && fresh {
		// Adopt existing ledgers before even an ineligible or paused run exits.
		err = markStateInitialized(dir, lock)
	}
	return
}
