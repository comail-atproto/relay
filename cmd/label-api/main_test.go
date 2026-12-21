// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHandleGetLabels_MethodNotAllowed(t *testing.T) {
	handler := handleGetLabels(nil)
	req := httptest.NewRequest(http.MethodPost, "/entities/labels", nil)
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}
}

func TestHandleGetLabels_MissingParams(t *testing.T) {
	handler := handleGetLabels(nil)

	tests := []struct {
		name  string
		query string
	}{
		{"no params", ""},
		{"only entity_type", "?entity_type=SenderDID"},
		{"only entity_id", "?entity_id=did:plc:abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/entities/labels"+tt.query, nil)
			rr := httptest.NewRecorder()
			handler(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d", rr.Code)
			}
		})
	}
}

func TestHandleGetLabels_DatabaseUnavailable(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://fixture@localhost/fixture")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()

	req := httptest.NewRequest(http.MethodGet, "/entities/labels?entity_type=SenderDID&entity_id=did:plc:fixture", nil)
	rr := httptest.NewRecorder()
	handleGetLabels(pool)(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
}

type fakeLabelRow struct {
	labels   []byte
	revision string
	err      error
}

func (r fakeLabelRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*[]byte) = r.labels
	*dest[1].(*string) = r.revision
	return nil
}

type fakeLabelQuerier struct{ row fakeLabelRow }

func (q fakeLabelQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return q.row }

// A review schema failure must disable review only: GET /entities/labels
// keeps serving with reviewEnabled=false and POST review answers 503.
func TestLabelReviewSchemaFailureKeepsLabelReads(t *testing.T) {
	enabled, token := configureLabelReview(context.Background(), nil, strings.Repeat("t", 32),
		func(context.Context, reviewSchemaDB) error { return errors.New("permission denied for schema public") })
	if enabled || token != "" {
		t.Fatalf("enabled=%v token=%q, want review disabled", enabled, token)
	}

	querier := fakeLabelQuerier{row: fakeLabelRow{
		labels:   []byte(`{"labels":{"auto_suspended":{"status":1}}}`),
		revision: "42",
	}}
	req := httptest.NewRequest(http.MethodGet, "/entities/labels?entity_type=SenderDID&entity_id=did:plc:fixture", nil)
	rr := httptest.NewRecorder()
	handleGetLabels(querier, enabled)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rr.Code, rr.Body)
	}
	var body struct {
		Labels        map[string]json.RawMessage `json:"labels"`
		ReviewEnabled bool                       `json:"reviewEnabled"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ReviewEnabled || body.Labels["auto_suspended"] == nil {
		t.Fatalf("GET body=%s, want labels with reviewEnabled=false", rr.Body)
	}

	stub := &reviewStub{}
	postBody := `{"did":"did:plc:abcdefghijklmnopqrstuvwx","label":"auto_suspended","revision":"42","actor":"operator","reason":"false campaign alert"}`
	postReq := httptest.NewRequest(http.MethodPost, "/entities/labels/review", strings.NewReader(postBody))
	postReq.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 32))
	postRR := httptest.NewRecorder()
	handleReviewLabels(stub, token)(postRR, postReq)
	if postRR.Code != http.StatusServiceUnavailable || stub.calls != 0 {
		t.Fatalf("POST status=%d calls=%d, want 503 with no review attempt", postRR.Code, stub.calls)
	}
	if body := strings.TrimSpace(postRR.Body.String()); body != "operator reviews are not configured" {
		t.Fatalf("disabled review body = %q, want the not-configured 503 Relay treats as non-mutating", body)
	}
}

func TestServerHasConservativeTimeouts(t *testing.T) {
	mux := http.NewServeMux()
	srv := newLabelAPIServer(":0", mux)

	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 5s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 10*time.Second {
		t.Errorf("ReadTimeout = %v, want 10s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 15*time.Second {
		t.Errorf("WriteTimeout = %v, want 15s", srv.WriteTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Errorf("IdleTimeout = %v, want 60s", srv.IdleTimeout)
	}
}
