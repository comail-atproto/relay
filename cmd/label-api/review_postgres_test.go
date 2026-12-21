// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The DSN must point at a disposable database: every test uses an isolated schema.
func TestPostgresLabelReview(t *testing.T) {
	dsn := os.Getenv("COMAIL_LABEL_REVIEW_TEST_DSN")
	if dsn == "" {
		t.Skip("set COMAIL_LABEL_REVIEW_TEST_DSN for native PostgreSQL integration")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	schema := fmt.Sprintf("review_test_%d", time.Now().UnixNano())
	if _, err = pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	isolated, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer isolated.Close()
	pool = isolated

	// This suite owns its disposable database, not Osprey's production tables.
	if _, err = pool.Exec(ctx, `CREATE TABLE entity_labels(entity_key TEXT PRIMARY KEY,labels JSONB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err = ensureLabelReviewSchema(ctx, pool); err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	const key = "SenderDID/" + did
	const labels = `{"labels":{"auto_suspended":{"status":1,"reasons":{"rule":"warming"}},"domain_spray_suspended":{"status":1}}}`
	if _, err = pool.Exec(ctx, `INSERT INTO entity_labels VALUES($1,$2::jsonb)`, key, labels); err != nil {
		t.Fatal(err)
	}
	read := func() (string, map[string]any) {
		t.Helper()
		var revision string
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT xmin::text,labels FROM entity_labels WHERE entity_key=$1`, key).Scan(&revision, &raw); err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		return revision, body["labels"].(map[string]any)
	}
	revision, _ := read()
	input := labelReviewRequest{DID: did, Label: "auto_suspended", Revision: revision, Actor: "operator", Reason: "confirmed false positive"}
	store := postgresLabelReviews{pool: pool}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() { result, err := store.ReviewLabels(ctx, input); results <- result.Changed; errs <- err })
	}
	wg.Wait()
	close(results)
	close(errs)
	changes := 0
	for changed := range results {
		if changed {
			changes++
		}
	}
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if changes != 1 {
		t.Fatalf("concurrent review changed %d times", changes)
	}
	_, current := read()
	if current["auto_suspended"] != nil || current["domain_spray_suspended"] == nil {
		t.Fatalf("cleared wrong labels: %v", current)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM operator_label_reviews WHERE actor='operator' AND reason='confirmed false positive'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count=%d, %v", count, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE entity_labels SET labels=$2::jsonb WHERE entity_key=$1`, key, labels); err != nil {
		t.Fatal(err)
	}
	retry := input
	retry.Actor = "second-operator"
	retry.Reason = "second reason"
	replayResult, err := store.ReviewLabels(ctx, retry)
	if err != nil || replayResult.Changed {
		t.Fatalf("replay cleared newer evidence: %+v,%v", replayResult, err)
	}
	if replayResult.Actor != "operator" || replayResult.Reason != "confirmed false positive" || replayResult.ReviewedAt == "" || !strings.Contains(string(replayResult.PriorLabel), `"status":1`) {
		t.Fatalf("replay receipt lost original review: %+v", replayResult)
	}
	newRevision, current := read()
	if current["auto_suspended"] == nil {
		t.Fatal("new block lost")
	}
	stale := input
	stale.Label = "domain_spray_suspended"
	if _, err = store.ReviewLabels(ctx, stale); !errors.Is(err, errReviewConflict) {
		t.Fatalf("stale evidence accepted: %v", err)
	}
	// An unavailable audit must roll back the label mutation.
	if _, err = pool.Exec(ctx, `ALTER TABLE operator_label_reviews ADD CONSTRAINT reject_audit CHECK(false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	input.Revision = newRevision
	if _, err = store.ReviewLabels(ctx, input); err == nil {
		t.Fatal("review committed without audit")
	}
	_, current = read()
	if current["auto_suspended"] == nil {
		t.Fatal("audit failure cleared label")
	}
	request := httptest.NewRequest("GET", "/entities/labels?entity_type=SenderDID&entity_id="+did, nil)
	response := httptest.NewRecorder()
	handleGetLabels(pool, true)(response, request)
	if response.Code != 200 {
		t.Fatalf("GET=%d", response.Code)
	}
	var snapshot struct {
		Revision      string
		ReviewEnabled bool
	}
	if err = json.Unmarshal(response.Body.Bytes(), &snapshot); err != nil || snapshot.Revision == "" || !snapshot.ReviewEnabled {
		t.Fatalf("review capability missing: %s %v", response.Body, err)
	}
	if _, err = pool.Exec(ctx, `DROP TABLE entity_labels`); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	handleGetLabels(pool)(response, request)
	if response.Code != 503 {
		t.Fatalf("database error appeared clear: %d", response.Code)
	}
}
