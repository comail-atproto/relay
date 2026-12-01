// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// These fixtures reset the applied record to exercise backfills on seeded rows.

import (
	"context"
	"strings"
	"testing"
	"time"
)

func seedOperatorInboundRow(t *testing.T, s *Store, subject, envFrom, rawHeaders string) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := s.InsertInboundMessage(ctx, &InboundMessage{
		ReceivedAt:     time.Now().UTC(),
		EnvelopeFrom:   envFrom,
		EnvelopeTo:     "postmaster@atmos.email",
		LocalPart:      "postmaster",
		Domain:         "atmos.email",
		Classification: InboundClassOperator,
		Subject:        subject,
		SizeBytes:      1024,
		RawHeaders:     rawHeaders,
		PayloadSummary: "",
		Disposition:    InboundDispDropped,
	})
	if err != nil {
		t.Fatalf("seed operator inbound row: %v", err)
	}
	return id
}

func readInboundRow(t *testing.T, s *Store, id int64) (string, string) {
	t.Helper()
	var class, summary string
	err := s.db.QueryRow(
		`SELECT classification, payload_summary FROM inbound_messages WHERE id = ?`, id,
	).Scan(&class, &summary)
	if err != nil {
		t.Fatalf("read inbound row %d: %v", id, err)
	}
	return class, summary
}

func TestDMARCBackfill_ReclassifiesGoogleReporter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"some unrelated subject",
		"noreply-dmarc-support@google.com",
		"From: noreply-dmarc-support@google.com\r\n",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	class, _ := readInboundRow(t, s, id)
	if class != InboundClassDMARCAggregate {
		t.Errorf("classification = %q, want %q", class, InboundClassDMARCAggregate)
	}
}

func TestDMARCBackfill_ReclassifiesByMicrosoftSubject(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"Report domain: example.com Submitter: microsoft.com Report-ID: 12345",
		"dmarcreport@microsoft.com",
		"From: dmarcreport@microsoft.com\r\n",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	class, _ := readInboundRow(t, s, id)
	if class != InboundClassDMARCAggregate {
		t.Errorf("classification = %q, want %q", class, InboundClassDMARCAggregate)
	}
}

func TestDMARCBackfill_ReclassifiesByZipHeader(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"forwarded report",
		"somebody@unknown-reporter.example",
		"Content-Type: application/zip; name=\"google.com!atmos.email!1715040000!1715126400.xml\"\r\n",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	class, _ := readInboundRow(t, s, id)
	if class != InboundClassDMARCAggregate {
		t.Errorf("classification = %q, want %q", class, InboundClassDMARCAggregate)
	}
}

func TestDMARCBackfill_LeavesNonDMARCOperatorRowsAlone(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"re: my account",
		"user@example.com",
		"From: user@example.com\r\nContent-Type: text/plain\r\n",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	class, summary := readInboundRow(t, s, id)
	if class != InboundClassOperator {
		t.Errorf("classification = %q, want %q (heuristics must not match)", class, InboundClassOperator)
	}
	if summary != "" {
		t.Errorf("payload_summary = %q; want unchanged empty", summary)
	}
}

func TestDMARCBackfill_PayloadSummarySet(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"Report domain: atmos.email",
		"noreply-dmarc-support@google.com",
		"",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	_, summary := readInboundRow(t, s, id)
	if !strings.Contains(summary, "DMARC aggregate report") {
		t.Errorf("payload_summary = %q; want substring %q", summary, "DMARC aggregate report")
	}
	if !strings.Contains(summary, "backfill") {
		t.Errorf("payload_summary = %q; want substring %q", summary, "backfill")
	}
}

// Reset only the fixture's applied record to confirm the row predicate itself
// also prevents a second classification change.
func TestDMARCBackfill_Idempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	id := seedOperatorInboundRow(t, s,
		"Report domain: atmos.email",
		"noreply-dmarc-support@google.com",
		"",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("first run: %v", err)
	}

	class1, summary1 := readInboundRow(t, s, id)
	if class1 != InboundClassDMARCAggregate {
		t.Fatalf("first run did not reclassify; class=%q", class1)
	}

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("second run: %v", err)
	}

	class2, summary2 := readInboundRow(t, s, id)
	if class2 != class1 || summary2 != summary1 {
		t.Errorf("second run mutated row: before=(%q,%q) after=(%q,%q)",
			class1, summary1, class2, summary2)
	}
}

func TestDMARCBackfill_HandlesEmptyTable(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run on empty table: %v", err)
	}

	var affected int
	if err := s.db.QueryRow(
		`SELECT affected_rows FROM data_migrations WHERE name = ?`, DMARCReportBackfill.Name,
	).Scan(&affected); err != nil {
		t.Fatalf("read data_migrations row: %v", err)
	}
	if affected != 0 {
		t.Errorf("affected_rows = %d, want 0", affected)
	}
}

func TestDMARCBackfill_AuditLogger_RecordsEach(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	seedOperatorInboundRow(t, s,
		"Report domain: a.example",
		"noreply-dmarc-support@google.com",
		"",
	)
	seedOperatorInboundRow(t, s,
		"Report domain: b.example",
		"dmarcreport@microsoft.com",
		"",
	)
	seedOperatorInboundRow(t, s,
		"forwarded zipped report",
		"unknown@example.com",
		"Content-Type: application/zip; name=\"x!y!1!2.xml\"\r\n",
	)
	seedOperatorInboundRow(t, s,
		"re: my account",
		"user@example.com",
		"",
	)

	resetMigrationRecord(t, s, DMARCReportBackfill.Name)
	if err := s.RunDataMigration(ctx, DMARCReportBackfill); err != nil {
		t.Fatalf("run backfill: %v", err)
	}

	var affected int
	var notes string
	if err := s.db.QueryRow(
		`SELECT affected_rows, notes FROM data_migrations WHERE name = ?`, DMARCReportBackfill.Name,
	).Scan(&affected, &notes); err != nil {
		t.Fatalf("read data_migrations row: %v", err)
	}
	if affected != 3 {
		t.Errorf("affected_rows = %d, want 3", affected)
	}
	if !strings.HasPrefix(notes, "3 rows:") {
		t.Errorf("notes = %q; want prefix %q", notes, "3 rows:")
	}
	if !strings.Contains(notes, "reclassify") {
		t.Errorf("notes = %q; want substring %q", notes, "reclassify")
	}
}

func TestDMARCBackfill_RegisteredInRunner(t *testing.T) {
	found := false
	for _, m := range registeredDataMigrations {
		if m.Name == DMARCReportBackfill.Name {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("DMARCReportBackfill not registered in registeredDataMigrations")
	}
}
