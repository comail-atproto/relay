// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// seedExportDB writes a populated relay.sqlite at a temp path and returns
// the path. The store is closed before return so the read-only export can
// open it cleanly (WAL checkpointed on close).
func seedExportDB(t *testing.T, seed func(ctx context.Context, s *relaystore.Store)) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.sqlite")
	s, err := relaystoretest.OpenPath(t, path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if err := relaystoretest.InsertMember(ctx, s, &relaystore.Member{
		DID: "did:plc:exp", Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if seed != nil {
		seed(ctx, s)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func insertExportBounce(t *testing.T, s *relaystore.Store, to, msgID string, code int, isTest bool, at time.Time) int64 {
	t.Helper()
	id, err := s.InsertMessage(context.Background(), &relaystore.Message{
		MemberDID: "did:plc:exp", FromAddr: "noreply@exp.example.com", ToAddr: to,
		MessageID: msgID, Status: relaystore.MsgBounced, SMTPCode: code, CreatedAt: at, IsTest: isTest,
	})
	if err != nil {
		t.Fatalf("InsertMessage %s: %v", msgID, err)
	}
	return id
}

// TestExportBounces_CSVGolden pins the CSV header + a known row, and that
// test-sends are excluded by default.
func TestExportBounces_CSVGolden(t *testing.T) {
	now := time.Now().UTC()
	path := seedExportDB(t, func(ctx context.Context, s *relaystore.Store) {
		insertExportBounce(t, s, "victim@gmail.com", "<real@exp.example.com>", 550, false, now)
		insertExportBounce(t, s, "seed@gmail.com", "<x.test-send@atmos.email>", 554, true, now)
	})

	var stdout, stderr bytes.Buffer
	code := runExportBounces([]string{"--db", path, "--format", "csv", "--since", "2000-01-01T00:00:00Z", "--until", "2100-01-01T00:00:00Z"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}

	rows, err := csv.NewReader(strings.NewReader(stdout.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 2 { // header + 1 real bounce (test-send excluded)
		t.Fatalf("got %d CSV rows (incl header), want 2: %v", len(rows), rows)
	}
	if strings.Join(rows[0], ",") != strings.Join(exportCSVHeader, ",") {
		t.Errorf("header = %v, want %v", rows[0], exportCSVHeader)
	}
	rec := rows[1]
	if rec[0] != "<real@exp.example.com>" || rec[3] != "victim@gmail.com" || rec[4] != "550" {
		t.Errorf("data row wrong: %v", rec)
	}
}

// TestExportBounces_IncludeTest surfaces test-sends with the flag.
func TestExportBounces_IncludeTest(t *testing.T) {
	now := time.Now().UTC()
	path := seedExportDB(t, func(ctx context.Context, s *relaystore.Store) {
		insertExportBounce(t, s, "victim@gmail.com", "<real@exp.example.com>", 550, false, now)
		insertExportBounce(t, s, "seed@gmail.com", "<x.test-send@atmos.email>", 554, true, now)
	})
	var stdout, stderr bytes.Buffer
	code := runExportBounces([]string{"--db", path, "--include-test", "--since", "2000-01-01T00:00:00Z", "--until", "2100-01-01T00:00:00Z"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	rows, _ := csv.NewReader(strings.NewReader(stdout.String())).ReadAll()
	if len(rows) != 3 { // header + 2
		t.Errorf("got %d rows, want 3 with --include-test", len(rows))
	}
}

// TestExportBounces_JSONLRoundTrip parses each line back via bufio.Scanner
// + json.Unmarshal, and checks cleared metadata is carried.
func TestExportBounces_JSONLRoundTrip(t *testing.T) {
	now := time.Now().UTC()
	var clearedID int64
	path := seedExportDB(t, func(ctx context.Context, s *relaystore.Store) {
		insertExportBounce(t, s, "a@gmail.com", "<a@exp.example.com>", 550, false, now)
		clearedID = insertExportBounce(t, s, "b@gmail.com", "<b@exp.example.com>", 554, false, now)
		if _, err := s.ClearBounce(ctx, clearedID, "scott", "bogus"); err != nil {
			t.Fatalf("ClearBounce: %v", err)
		}
	})

	var stdout, stderr bytes.Buffer
	code := runExportBounces([]string{"--db", path, "--format", "jsonl", "--since", "2000-01-01T00:00:00Z", "--until", "2100-01-01T00:00:00Z"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}

	sc := bufio.NewScanner(strings.NewReader(stdout.String()))
	var n, clearedSeen int
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r exportBounceRow
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		n++
		if r.ToAddr == "b@gmail.com" {
			clearedSeen++
			if r.ClearedActor != "scott" || r.ClearedReason != "bogus" || r.ClearedAt == "" {
				t.Errorf("cleared metadata missing on exported row: %+v", r)
			}
		} else if r.ClearedAt != "" || r.ClearedActor != "" {
			t.Errorf("uncleared row carries cleared metadata: %+v", r)
		}
	}
	if n != 2 {
		t.Errorf("got %d JSONL rows, want 2", n)
	}
	if clearedSeen != 1 {
		t.Errorf("cleared row not present in export")
	}
}

// TestExportBounces_EmptyWritesHeader: zero results still exit 0 with a
// CSV header row.
func TestExportBounces_EmptyWritesHeader(t *testing.T) {
	path := seedExportDB(t, nil)
	var stdout, stderr bytes.Buffer
	code := runExportBounces([]string{"--db", path, "--format", "csv"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	rows, _ := csv.NewReader(strings.NewReader(stdout.String())).ReadAll()
	if len(rows) != 1 {
		t.Errorf("empty export got %d rows, want 1 (header only)", len(rows))
	}
}

// TestExportBounces_InvalidFormat exits 2 (usage error).
func TestExportBounces_InvalidFormat(t *testing.T) {
	path := seedExportDB(t, nil)
	var stdout, stderr bytes.Buffer
	if code := runExportBounces([]string{"--db", path, "--format", "xml"}, &stdout, &stderr); code != exitUsage {
		t.Errorf("exit = %d, want %d for bad format", code, exitUsage)
	}
}

// TestExportBounces_InvalidSince exits 2.
func TestExportBounces_InvalidSince(t *testing.T) {
	path := seedExportDB(t, nil)
	var stdout, stderr bytes.Buffer
	if code := runExportBounces([]string{"--db", path, "--since", "yesterday"}, &stdout, &stderr); code != exitUsage {
		t.Errorf("exit = %d, want %d for bad --since", code, exitUsage)
	}
}

// TestExportBounces_Pagination inserts exportPageSize+1 bounces and checks
// they all export — proving the paginated loop advances past one page.
func TestExportBounces_Pagination(t *testing.T) {
	now := time.Now().UTC()
	path := seedExportDB(t, func(ctx context.Context, s *relaystore.Store) {
		for i := 0; i < exportPageSize+1; i++ {
			insertExportBounce(t, s, "r@gmail.com",
				"<p"+strconv.Itoa(i)+"@exp.example.com>",
				550, false, now.Add(-time.Duration(i)*time.Second))
		}
	})
	var stdout, stderr bytes.Buffer
	code := runExportBounces([]string{"--db", path, "--format", "jsonl", "--since", "2000-01-01T00:00:00Z", "--until", "2100-01-01T00:00:00Z"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	n := 0
	sc := bufio.NewScanner(strings.NewReader(stdout.String()))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) > 0 {
			n++
		}
	}
	if n != exportPageSize+1 {
		t.Errorf("paginated export got %d rows, want %d", n, exportPageSize+1)
	}
}
