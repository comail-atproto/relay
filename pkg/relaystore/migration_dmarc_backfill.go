// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Reclassify historical operator-mail rows that match DMARC report heuristics.
// This changes only classification and payload_summary: inbound_messages never
// stored the original report body, so SPF/DKIM results cannot be recovered and
// no dmarc_reports or dmarc_records rows are created.
//
// Any of these case-insensitive checks can identify a candidate:
//   - The subject contains "Report domain:".
//   - The envelope sender contains a known reporter fragment.
//   - Raw headers contain both "application/zip" and ".xml".
//
// These are heuristics, not proof of report contents; nonmatches remain operator
// mail. False positives can expose ordinary mail in DMARC views. The framework
// provides rollback, a matching-row cap, audit logging, and skip/dry-run controls.
// Applied migration records prevent reexecution.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

// dmarcBackfillPayloadSummary identifies classification-only backfills whose
// original report bodies were not stored.
const dmarcBackfillPayloadSummary = "DMARC aggregate report (reclassified by backfill; body not stored at ingest, pre-#1066)"

// dmarcReporterEnvFromFragments uses substrings because reporter localparts
// and subdomains vary.
var dmarcReporterEnvFromFragments = []string{
	"noreply-dmarc-support@google.com",
	"dmarcreport@microsoft.com",
	"dmarchelp@comcast.net",
	"dmarc_support@",      // yahoodns.net suffix and variants
	"postmaster@reports.", // generic reports.<domain>
	"dmarc-reports@",      // generic
}

// looksLikeDMARCReport accepts a match from any of the case-insensitive heuristics.
func looksLikeDMARCReport(subject, envelopeFrom, rawHeaders string) bool {
	if strings.Contains(strings.ToLower(subject), "report domain:") {
		return true
	}
	efLower := strings.ToLower(envelopeFrom)
	for _, needle := range dmarcReporterEnvFromFragments {
		if strings.Contains(efLower, needle) {
			return true
		}
	}
	rhLower := strings.ToLower(rawHeaders)
	if strings.Contains(rhLower, "application/zip") && strings.Contains(rhLower, ".xml") {
		return true
	}
	return false
}

// countDMARCBackfillCandidates counts matching operator rows for the row cap.
// Apply uses the same report heuristics.
func countDMARCBackfillCandidates(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT subject, envelope_from, raw_headers
		 FROM inbound_messages
		 WHERE classification = ?`,
		InboundClassOperator,
	)
	if err != nil {
		return 0, fmt.Errorf("scan operator rows: %w", err)
	}
	defer rows.Close()
	var n int
	for rows.Next() {
		var subject, envFrom, rawHeaders string
		if err := rows.Scan(&subject, &envFrom, &rawHeaders); err != nil {
			return 0, fmt.Errorf("scan candidate row: %w", err)
		}
		if looksLikeDMARCReport(subject, envFrom, rawHeaders) {
			n++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate candidate rows: %w", err)
	}
	return n, nil
}

// DMARCReportBackfill reclassifies matching historical operator-mail rows.
var DMARCReportBackfill = DataMigration{
	Name:        "2026-05-19-dmarc-report-backfill",
	Description: "Reclassify pre-PR-#1066 operator-classified rows that were in fact DMARC aggregate reports.",

	// Abort before applying when the matching candidate count exceeds 5,000.
	CountCap: 5000,

	CountAffected: func(ctx context.Context, _ *Store, tx *sql.Tx) (int, error) {
		return countDMARCBackfillCandidates(ctx, tx)
	},

	Apply: func(ctx context.Context, _ *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		// Close the read cursor before updating the staged candidate rows.
		rows, err := tx.QueryContext(ctx,
			`SELECT id, subject, envelope_from, raw_headers
			 FROM inbound_messages
			 WHERE classification = ?`,
			InboundClassOperator,
		)
		if err != nil {
			return 0, fmt.Errorf("scan operator rows: %w", err)
		}
		type candidate struct {
			id      int64
			subject string
			envFrom string
		}
		var hits []candidate
		for rows.Next() {
			var id int64
			var subject, envFrom, rawHeaders string
			if err := rows.Scan(&id, &subject, &envFrom, &rawHeaders); err != nil {
				rows.Close()
				return 0, fmt.Errorf("scan row: %w", err)
			}
			if looksLikeDMARCReport(subject, envFrom, rawHeaders) {
				hits = append(hits, candidate{id: id, subject: subject, envFrom: envFrom})
			}
		}
		if cerr := rows.Close(); cerr != nil {
			return 0, fmt.Errorf("close candidate rows: %w", cerr)
		}
		if rerr := rows.Err(); rerr != nil {
			return 0, fmt.Errorf("iterate candidate rows: %w", rerr)
		}
		if len(hits) == 0 {
			return 0, nil
		}

		stmt, err := tx.PrepareContext(ctx,
			`UPDATE inbound_messages
			    SET classification = ?, payload_summary = ?
			  WHERE id = ?`,
		)
		if err != nil {
			return 0, fmt.Errorf("prepare update: %w", err)
		}
		defer stmt.Close()

		var applied int
		for _, h := range hits {
			if _, err := stmt.ExecContext(ctx,
				InboundClassDMARCAggregate, dmarcBackfillPayloadSummary, h.id,
			); err != nil {
				return applied, fmt.Errorf("update inbound_id=%d: %w", h.id, err)
			}
			// Audit by inbound row ID because these messages may have no member DID.
			detail := h.envFrom
			if detail == "" {
				detail = h.subject
			}
			audit.Row("inbound:"+strconv.FormatInt(h.id, 10), "reclassify", detail)
			applied++
		}
		return applied, nil
	},
}
