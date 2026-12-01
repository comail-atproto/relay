// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOwnedDomainsBatchStartupWait(t *testing.T) {
	now := time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC)
	interval := 6 * time.Hour
	cases := []struct {
		name     string
		last     time.Time
		lastOK   bool
		interval time.Duration
		want     time.Duration
	}{
		{"no record fires now", time.Time{}, false, interval, 0},
		{"zero interval fires now", now.Add(-1 * time.Hour), true, 0, 0},
		{"overdue fires now", now.Add(-2 * interval), true, interval, 0},
		{"exactly one interval fires now", now.Add(-interval), true, interval, 0},
		{"just sent waits remainder", now.Add(-1 * time.Hour), true, interval, 5 * time.Hour},
		{"clock skew fires now", now.Add(1 * time.Hour), true, interval, 0},
	}
	for _, c := range cases {
		if got := ownedDomainsBatchStartupWait(c.last, c.lastOK, c.interval, now); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestOwnedDomainsBatchLastRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, OwnedDomainsBatchStateFilename)

	if _, ok := readOwnedDomainsBatchLast(path); ok {
		t.Fatal("missing file should return ok=false")
	}

	want := time.Date(2026, 6, 27, 11, 0, 0, 0, time.UTC)
	writeOwnedDomainsBatchLast(path, want)
	got, ok := readOwnedDomainsBatchLast(path)
	if !ok {
		t.Fatal("after write, read should return ok=true")
	}
	if !got.Equal(time.Unix(want.Unix(), 0)) {
		t.Errorf("roundtrip got %v, want %v", got, want)
	}

	// Garbage / empty file degrades to ok=false, never errors.
	if err := os.WriteFile(path, []byte("not-a-number"), 0o644); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	if _, ok := readOwnedDomainsBatchLast(path); ok {
		t.Error("garbage file should return ok=false")
	}
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if _, ok := readOwnedDomainsBatchLast(path); ok {
		t.Error("empty file should return ok=false")
	}
}
