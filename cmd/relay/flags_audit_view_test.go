// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func TestReadFlagAuditEntriesNewestFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	on := true
	entries := []auditEntry{
		{
			Timestamp: time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC),
			Action:    "set", Key: "groupware", Reason: "start pilot",
			After: &featureflags.Override{Value: &on},
		},
		{
			Timestamp: time.Date(2026, 8, 4, 13, 0, 0, 0, time.UTC),
			Action:    "member_add", Key: "groupware", Reason: "add jekkoh",
			Subjects: []string{"did:plc:b"},
			Before:   &featureflags.Override{DIDs: []string{"did:plc:a"}},
			After:    &featureflags.Override{DIDs: []string{"did:plc:a", "did:plc:b"}},
		},
	}
	for _, entry := range entries {
		if err := appendAudit(path, entry); err != nil {
			t.Fatal(err)
		}
	}

	rows, warning := readFlagAuditEntries(path, 20)
	if warning != "" {
		t.Fatalf("warning = %q, want none", warning)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].Action != "member_add" || rows[0].Reason != "add jekkoh" {
		t.Fatalf("newest row = %+v", rows[0])
	}
	if len(rows[0].Subjects) != 1 || rows[0].Subjects[0] != "did:plc:b" {
		t.Errorf("subjects = %v", rows[0].Subjects)
	}
	if rows[0].Before == nil || len(rows[0].Before.DIDs) != 1 || rows[0].Before.DIDs[0] != "did:plc:a" {
		t.Fatalf("before state lost: %+v", rows[0].Before)
	}
}

func TestReadFlagAuditEntriesMissingAndMalformed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.log")
	if rows, warning := readFlagAuditEntries(missing, 20); len(rows) != 0 || warning != "" {
		t.Fatalf("missing log = (%v, %q), want empty normal state", rows, warning)
	}

	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows, warning := readFlagAuditEntries(path, 20)
	if len(rows) != 0 || !strings.Contains(warning, "malformed") {
		t.Fatalf("malformed log = (%v, %q)", rows, warning)
	}
}
