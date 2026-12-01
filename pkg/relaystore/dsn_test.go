// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"strings"
	"testing"
)

func TestWithSQLitePragmas_AppendsToBareFile(t *testing.T) {
	got := withSQLitePragmas("/var/lib/atmos-relay/relay.sqlite",
		"busy_timeout(5000)",
		"journal_mode(WAL)",
	)
	if !strings.Contains(got, "?_pragma=busy_timeout(5000)") {
		t.Errorf("got %q, expected first pragma after ?", got)
	}
	if !strings.Contains(got, "&_pragma=journal_mode(WAL)") {
		t.Errorf("got %q, expected second pragma after &", got)
	}
}

func TestWithSQLitePragmas_AppendsToExistingQuery(t *testing.T) {
	got := withSQLitePragmas("file:db?cache=shared", "busy_timeout(5000)")
	if !strings.Contains(got, "?cache=shared") {
		t.Errorf("got %q, lost the existing cache=shared param", got)
	}
	if !strings.Contains(got, "&_pragma=busy_timeout(5000)") {
		t.Errorf("got %q, expected pragma appended with &", got)
	}
}

func TestWithSQLitePragmas_SkipsAlreadyPresentTarget(t *testing.T) {
	got := withSQLitePragmas("file:db?_pragma=busy_timeout(9000)", "busy_timeout(5000)", "journal_mode(WAL)")
	// existing busy_timeout wins
	if !strings.Contains(got, "_pragma=busy_timeout(9000)") {
		t.Errorf("got %q, expected caller-supplied busy_timeout(9000) preserved", got)
	}
	if strings.Contains(got, "busy_timeout(5000)") {
		t.Errorf("got %q, default busy_timeout(5000) should NOT have been added", got)
	}
	// journal_mode wasn't present so it should be added
	if !strings.Contains(got, "_pragma=journal_mode(WAL)") {
		t.Errorf("got %q, expected journal_mode added", got)
	}
}

func TestWithSQLitePragmas_BareMemoryConvertedToURI(t *testing.T) {
	got := withSQLitePragmas(":memory:", "busy_timeout(5000)")
	if !strings.HasPrefix(got, "file::memory:") {
		t.Errorf("got %q, expected file::memory: prefix for bare :memory:", got)
	}
	if !strings.Contains(got, "?_pragma=busy_timeout(5000)") {
		t.Errorf("got %q, expected pragma attached", got)
	}
}

func TestWithSQLitePragmas_NothingToAdd(t *testing.T) {
	// All pragmas already present → return DSN unchanged.
	in := "file:db?_pragma=busy_timeout(9000)&_pragma=journal_mode(WAL)"
	got := withSQLitePragmas(in, "busy_timeout(5000)", "journal_mode(WAL)")
	if got != in {
		t.Errorf("got %q, want %q (all targets already present, DSN must be unchanged)", got, in)
	}
}
