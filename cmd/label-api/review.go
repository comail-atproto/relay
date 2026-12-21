// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errReviewConflict = errors.New("suspension changed; reload before reviewing")

type labelReviewRequest struct {
	DID      string `json:"did"`
	Label    string `json:"label"`
	Revision string `json:"revision"`
	Actor    string `json:"actor"`
	Reason   string `json:"reason"`
}

// labelReviewResult is the receipt returned to Relay. On an idempotent
// replay (changed=false) it carries the stored review's original actor,
// reason, reviewedAt and prior label, so a retry audits the first review.
type labelReviewResult struct {
	Changed    bool            `json:"changed"`
	Actor      string          `json:"actor,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	ReviewedAt string          `json:"reviewedAt,omitempty"`
	PriorLabel json.RawMessage `json:"priorLabel,omitempty"`
}

type labelReviewStore interface {
	ReviewLabels(context.Context, labelReviewRequest) (labelReviewResult, error)
}
type postgresLabelReviews struct{ pool *pgxpool.Pool }

// reviewSchemaDB is the narrow database surface used to prepare the review
// table. *pgxpool.Pool implements it.
type reviewSchemaDB interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// ensureLabelReviewSchema accepts a pre-created table. PostgreSQL checks
// schema CREATE permission on CREATE TABLE IF NOT EXISTS before noticing the
// table exists, so probe first and only issue DDL when it is missing.
func ensureLabelReviewSchema(ctx context.Context, db reviewSchemaDB) error {
	if _, err := db.Exec(ctx, "SELECT 1 FROM operator_label_reviews LIMIT 0"); err == nil {
		return nil
	}
	_, err := db.Exec(ctx, `CREATE TABLE IF NOT EXISTS operator_label_reviews (
		entity_key TEXT NOT NULL, revision TEXT NOT NULL, label TEXT NOT NULL,
		actor TEXT NOT NULL, reason TEXT NOT NULL, prior_label JSONB NOT NULL,
		reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		PRIMARY KEY(entity_key, revision, label))`)
	return err
}

func fetchLabelReviewReceipt(ctx context.Context, tx pgx.Tx, key, revision, label string) (labelReviewResult, bool, error) {
	var result labelReviewResult
	var reviewedAt time.Time
	var priorLabel []byte
	err := tx.QueryRow(ctx, `SELECT actor, reason, reviewed_at, prior_label FROM operator_label_reviews WHERE entity_key=$1 AND revision=$2 AND label=$3`, key, revision, label).
		Scan(&result.Actor, &result.Reason, &reviewedAt, &priorLabel)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, false, nil
	}
	if err != nil {
		return result, false, err
	}
	result.ReviewedAt = reviewedAt.UTC().Format(time.RFC3339Nano)
	result.PriorLabel = json.RawMessage(priorLabel)
	return result, true, nil
}

// ReviewLabels compares PostgreSQL's row revision while holding its row lock.
// The receipt and mutation commit together; replay never clears newer evidence.
func (s postgresLabelReviews) ReviewLabels(ctx context.Context, input labelReviewRequest) (labelReviewResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return labelReviewResult{}, err
	}
	defer tx.Rollback(ctx)
	key := "SenderDID/" + input.DID
	if receipt, replay, err := fetchLabelReviewReceipt(ctx, tx, key, input.Revision, input.Label); err != nil {
		return labelReviewResult{}, err
	} else if replay {
		return receipt, nil
	}
	var raw []byte
	var revision string
	if err := tx.QueryRow(ctx, `SELECT labels, xmin::text FROM entity_labels WHERE entity_key=$1 FOR UPDATE`, key).Scan(&raw, &revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return labelReviewResult{}, errReviewConflict
		}
		return labelReviewResult{}, err
	}
	// Recheck the receipt after taking the lock: another identical request
	// may have committed between the first receipt read and lock acquisition.
	if receipt, replay, err := fetchLabelReviewReceipt(ctx, tx, key, input.Revision, input.Label); err != nil {
		return labelReviewResult{}, err
	} else if replay {
		return receipt, nil
	}
	var labels struct {
		Labels map[string]json.RawMessage `json:"labels"`
	}
	if err := json.Unmarshal(raw, &labels); err != nil {
		return labelReviewResult{}, err
	}
	var prior struct {
		Status int `json:"status"`
	}
	if revision != input.Revision || json.Unmarshal(labels.Labels[input.Label], &prior) != nil || prior.Status != 1 {
		return labelReviewResult{}, errReviewConflict
	}
	var reviewedAt time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO operator_label_reviews(entity_key, revision, label, actor, reason, prior_label) VALUES ($1,$2,$3,$4,$5,$6::jsonb) RETURNING reviewed_at`, key, revision, input.Label, input.Actor, input.Reason, string(labels.Labels[input.Label])).Scan(&reviewedAt); err != nil {
		return labelReviewResult{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE entity_labels SET labels=labels #- ARRAY['labels',$2] WHERE entity_key=$1`, key, input.Label); err != nil {
		return labelReviewResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return labelReviewResult{}, err
	}
	return labelReviewResult{
		Changed: true, Actor: input.Actor, Reason: input.Reason,
		ReviewedAt: reviewedAt.UTC().Format(time.RFC3339Nano),
		PriorLabel: labels.Labels[input.Label],
	}, nil
}

func handleReviewLabels(store labelReviewStore, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if len(token) < 32 {
			http.Error(w, "operator reviews are not configured", http.StatusServiceUnavailable)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var input labelReviewRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			http.Error(w, "invalid review", http.StatusBadRequest)
			return
		}
		if decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid review", http.StatusBadRequest)
			return
		}
		revision, err := strconv.ParseUint(input.Revision, 10, 32)
		validLabel := input.Label == "auto_suspended" || input.Label == "domain_spray_suspended" || input.Label == "burst_warming"
		if !did.Valid(input.DID) || !validLabel || err != nil || revision == 0 || strings.TrimSpace(input.Actor) == "" || strings.TrimSpace(input.Reason) == "" || len(input.Reason) > 2000 {
			http.Error(w, "review requires current revision, supported label, actor and reason", http.StatusBadRequest)
			return
		}
		result, err := store.ReviewLabels(r.Context(), input)
		if errors.Is(err, errReviewConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, "review could not be saved", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}
}
