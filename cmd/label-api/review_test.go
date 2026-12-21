// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// reviewSchemaStub records DDL and lets a test fail CREATE with the same
// permission error PostgreSQL raises on a pre-created table.
type reviewSchemaStub struct {
	queries   []string
	probeErr  error
	createErr error
}

func (s *reviewSchemaStub) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	s.queries = append(s.queries, sql)
	if strings.HasPrefix(sql, "SELECT 1 FROM operator_label_reviews") {
		return pgconn.CommandTag{}, s.probeErr
	}
	return pgconn.CommandTag{}, s.createErr
}

// A pre-created table must not require schema CREATE permission. PostgreSQL
// checks that permission on CREATE TABLE IF NOT EXISTS before noticing the
// table exists, so the probe must short-circuit the DDL.
func TestEnsureLabelReviewSchemaAcceptsPreCreatedTable(t *testing.T) {
	db := &reviewSchemaStub{createErr: &pgconn.PgError{Code: "42501", Message: "permission denied for schema public"}}
	if err := ensureLabelReviewSchema(t.Context(), db); err != nil {
		t.Fatalf("pre-created table without schema CREATE permission: %v", err)
	}
	for _, query := range db.queries {
		if strings.HasPrefix(query, "CREATE TABLE") {
			t.Fatalf("issued CREATE despite an existing table: %v", db.queries)
		}
	}
}

func TestEnsureLabelReviewSchemaCreatesMissingTable(t *testing.T) {
	db := &reviewSchemaStub{probeErr: &pgconn.PgError{Code: "42P01", Message: `relation "operator_label_reviews" does not exist`}}
	if err := ensureLabelReviewSchema(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	created := false
	for _, query := range db.queries {
		if strings.HasPrefix(query, "CREATE TABLE IF NOT EXISTS operator_label_reviews") {
			created = true
		}
	}
	if !created {
		t.Fatalf("missing table did not issue CREATE: %v", db.queries)
	}
}

type reviewStub struct {
	calls  int
	result labelReviewResult
}

func (s *reviewStub) ReviewLabels(context.Context, labelReviewRequest) (labelReviewResult, error) {
	s.calls++
	if s.result.Changed || s.result.Actor != "" {
		return s.result, nil
	}
	return labelReviewResult{Changed: true, Actor: "operator", Reason: "false campaign alert"}, nil
}

func TestLabelReviewRequiresCredentialAndExplicitEvidence(t *testing.T) {
	const token = "01234567890123456789012345678901"
	for _, tc := range []struct {
		auth, body string
		want       int
	}{
		{"", `{}`, http.StatusUnauthorized},
		{"Bearer wrong", `{}`, http.StatusUnauthorized},
		{"Bearer " + token, `{}`, http.StatusBadRequest},
		{"Bearer " + token, `{"did":"did:plc:abcdefghijklmnopqrstuvwx","label":"auto_suspended","revision":"42","actor":"operator","reason":"false campaign alert"}`, http.StatusOK},
		{"Bearer " + token, `{"did":"did:plc:abcdefghijklmnopqrstuvwx","label":"highly_trusted","revision":"42","actor":"operator","reason":"change trust"}`, http.StatusBadRequest},
	} {
		s := &reviewStub{}
		r := httptest.NewRequest(http.MethodPost, "/entities/labels/review", strings.NewReader(tc.body))
		r.Header.Set("Authorization", tc.auth)
		w := httptest.NewRecorder()
		handleReviewLabels(s, token).ServeHTTP(w, r)
		if w.Code != tc.want || (s.calls != 0 && tc.want != http.StatusOK) {
			t.Fatalf("status=%d calls=%d want=%d", w.Code, s.calls, tc.want)
		}
	}
}

// An idempotent replay must return the stored receipt: the original actor,
// reason, reviewedAt and prior label, even when the retry caller differs.
func TestLabelReviewReplayReturnsStoredReceipt(t *testing.T) {
	const token = "01234567890123456789012345678901"
	stub := &reviewStub{result: labelReviewResult{
		Changed: false, Actor: "original-operator", Reason: "confirmed false campaign",
		ReviewedAt: "2026-12-01T10:00:00Z", PriorLabel: json.RawMessage(`{"status":1}`),
	}}
	body := `{"did":"did:plc:abcdefghijklmnopqrstuvwx","label":"auto_suspended","revision":"42","actor":"second-operator","reason":"second reason"}`
	r := httptest.NewRequest(http.MethodPost, "/entities/labels/review", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handleReviewLabels(stub, token).ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var got labelReviewResult
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Changed || got.Actor != "original-operator" || got.Reason != "confirmed false campaign" ||
		got.ReviewedAt != "2026-12-01T10:00:00Z" || string(got.PriorLabel) != `{"status":1}` {
		t.Fatalf("replay receipt = %+v, want original review details", got)
	}
}
