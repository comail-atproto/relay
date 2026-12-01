// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Offline CLI bounce export (chainlink #914, parent #909).
//
//   relay admin export bounces [flags]
//
// A scriptable dump of bounced messages in a time range to CSV or JSONL
// for ops automation (log aggregation, postmortem evidence, weekly
// review). Runs on atmos-relay where the SQLite DB lives; opens the DB
// read-only so it can run alongside the live relay without blocking it.
// Streams via paginated ListBounces (page size 1000) so a million-row
// dump doesn't load everything into memory.

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// exportPageSize bounds memory: ListBounces is called in a loop with this
// many rows per page rather than one unbounded query.
const exportPageSize = 1000

// exitUsage / exitDBError are the non-zero exit codes the export uses so
// scripts can distinguish a bad invocation from a runtime failure. Exit 0
// is success (including an empty result, which still writes the CSV header).
const (
	exitUsage   = 2
	exitDBError = 1
)

// exportBounceRow is the serialisation shape for one exported bounce —
// json tags drive JSONL, the field order drives the CSV column order.
// Timestamps are pre-formatted RFC3339 (empty string when zero) so both
// formats are deterministic and round-trippable.
type exportBounceRow struct {
	MessageID     string `json:"message_id"`
	MemberDID     string `json:"member_did"`
	FromAddr      string `json:"from_addr"`
	ToAddr        string `json:"to_addr"`
	SMTPCode      int    `json:"smtp_code"`
	EventType     string `json:"event_type"`
	Details       string `json:"details"`
	CreatedAt     string `json:"created_at"`
	ClearedAt     string `json:"cleared_at"`
	ClearedActor  string `json:"cleared_actor"`
	ClearedReason string `json:"cleared_reason"`
}

var exportCSVHeader = []string{
	"message_id", "member_did", "from_addr", "to_addr", "smtp_code",
	"event_type", "details", "created_at", "cleared_at", "cleared_actor", "cleared_reason",
}

// runAdminExportIfRequested intercepts `relay admin export bounces ...`
// before the server boots. Returns false when the args don't match (so
// main proceeds to start the relay as usual); otherwise it runs the export
// and never returns — it os.Exit()s with the appropriate code.
func runAdminExportIfRequested() bool {
	a := os.Args[1:]
	if len(a) < 3 || a[0] != "admin" || a[1] != "export" || a[2] != "bounces" {
		return false
	}
	os.Exit(runExportBounces(a[3:], os.Stdout, os.Stderr))
	return true // unreachable
}

// runExportBounces parses flags from args, runs the export to the chosen
// output, and returns the process exit code. Split from the os.Exit
// wrapper so tests can drive it directly.
func runExportBounces(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("admin export bounces", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		sinceStr    = fs.String("since", "", "lower bound (RFC3339); default 24h ago")
		untilStr    = fs.String("until", "", "upper bound, exclusive (RFC3339); default now")
		memberDID   = fs.String("member-did", "", "filter to a single member DID")
		domain      = fs.String("domain", "", "filter to a recipient domain (suffix match)")
		format      = fs.String("format", "csv", "output format: csv | jsonl")
		output      = fs.String("output", "-", "output path, or - for stdout")
		includeTest = fs.Bool("include-test", false, "include relay-originated test/warmup bounces")
		dbPath      = fs.String("db", "", "path to relay.sqlite; default <config StateDir>/relay.sqlite")
	)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	if *format != "csv" && *format != "jsonl" {
		fmt.Fprintf(stderr, "invalid --format %q: want csv or jsonl\n", *format)
		return exitUsage
	}

	now := time.Now().UTC()
	filter := relaystore.BounceListFilter{
		Since:           now.Add(-24 * time.Hour),
		Until:           now,
		MemberDID:       *memberDID,
		RecipientDomain: *domain,
		IncludeTest:     *includeTest,
		ShowCleared:     true, // a full export includes cleared rows + their metadata
	}
	if *sinceStr != "" {
		t, err := time.Parse(time.RFC3339, *sinceStr)
		if err != nil {
			fmt.Fprintf(stderr, "invalid --since %q: %v\n", *sinceStr, err)
			return exitUsage
		}
		filter.Since = t
	}
	if *untilStr != "" {
		t, err := time.Parse(time.RFC3339, *untilStr)
		if err != nil {
			fmt.Fprintf(stderr, "invalid --until %q: %v\n", *untilStr, err)
			return exitUsage
		}
		filter.Until = t
	}

	resolvedDB := *dbPath
	if resolvedDB == "" {
		cfg, err := loadConfig(*flagConfigPath)
		if err != nil {
			fmt.Fprintf(stderr, "resolve db path from config: %v (pass --db to override)\n", err)
			return exitUsage
		}
		resolvedDB = cfg.StateDir + "/relay.sqlite"
	}

	store, err := relaystore.NewReadOnly(resolvedDB)
	if err != nil {
		fmt.Fprintf(stderr, "open db %s: %v\n", resolvedDB, err)
		return exitDBError
	}
	defer store.Close()

	// Resolve the output sink.
	var out io.Writer = stdout
	if *output != "-" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(stderr, "create output %s: %v\n", *output, err)
			return exitDBError
		}
		defer f.Close()
		out = f
	}

	if err := streamBounces(context.Background(), store, filter, *format, out); err != nil {
		fmt.Fprintf(stderr, "export: %v\n", err)
		return exitDBError
	}
	return 0
}

// streamBounces pages through ListBounces and writes each page in the
// chosen format, never holding more than exportPageSize rows in memory.
func streamBounces(ctx context.Context, store *relaystore.Store, filter relaystore.BounceListFilter, format string, out io.Writer) error {
	switch format {
	case "csv":
		return streamCSV(ctx, store, filter, out)
	case "jsonl":
		return streamJSONL(ctx, store, filter, out)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func streamCSV(ctx context.Context, store *relaystore.Store, filter relaystore.BounceListFilter, out io.Writer) error {
	cw := csv.NewWriter(out)
	if err := cw.Write(exportCSVHeader); err != nil {
		return err
	}
	err := forEachBouncePage(ctx, store, filter, func(r exportBounceRow) error {
		return cw.Write([]string{
			r.MessageID, r.MemberDID, r.FromAddr, r.ToAddr, strconv.Itoa(r.SMTPCode),
			r.EventType, r.Details, r.CreatedAt, r.ClearedAt, r.ClearedActor, r.ClearedReason,
		})
	})
	if err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}

func streamJSONL(ctx context.Context, store *relaystore.Store, filter relaystore.BounceListFilter, out io.Writer) error {
	enc := json.NewEncoder(out)
	return forEachBouncePage(ctx, store, filter, func(r exportBounceRow) error {
		return enc.Encode(r) // Encode appends a newline → one object per line
	})
}

// forEachBouncePage drives the paginated scan and invokes emit for each
// row. Stops when a page returns fewer than exportPageSize rows.
func forEachBouncePage(ctx context.Context, store *relaystore.Store, filter relaystore.BounceListFilter, emit func(exportBounceRow) error) error {
	filter.Limit = exportPageSize
	filter.Offset = 0
	for {
		page, err := store.ListBounces(ctx, filter)
		if err != nil {
			return err
		}
		for _, b := range page {
			if err := emit(toExportRow(b)); err != nil {
				return err
			}
		}
		if len(page) < exportPageSize {
			return nil
		}
		filter.Offset += exportPageSize
	}
}

func toExportRow(b relaystore.BounceRecord) exportBounceRow {
	r := exportBounceRow{
		MessageID:     b.MessageID,
		MemberDID:     b.MemberDID,
		FromAddr:      b.FromAddr,
		ToAddr:        b.ToAddr,
		SMTPCode:      b.SMTPCode,
		EventType:     b.BounceEventType,
		Details:       b.BounceDetails,
		CreatedAt:     formatExportTime(b.CreatedAt),
		ClearedActor:  b.ClearedActor,
		ClearedReason: b.ClearedReason,
	}
	if b.Cleared {
		r.ClearedAt = formatExportTime(b.ClearedAt)
	}
	return r
}

func formatExportTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
