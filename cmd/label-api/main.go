// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	addr := flag.String("addr", ":5004", "listen address")
	flag.Parse()

	dsn := os.Getenv("PG_DSN")
	if dsn == "" {
		log.Fatal("PG_DSN environment variable is required")
	}

	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		log.Fatalf("connect to postgres: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(context.Background()); err != nil {
		log.Fatalf("ping postgres: %v", err)
	}
	log.Printf("connected to postgres")

	mux := http.NewServeMux()
	reviewToken := os.Getenv("OSPREY_OPERATOR_TOKEN")
	reviewEnabled, reviewToken := configureLabelReview(context.Background(), pool, reviewToken, ensureLabelReviewSchema)
	mux.HandleFunc("/entities/labels", handleGetLabels(pool, reviewEnabled))
	mux.HandleFunc("/entities/labels/review", handleReviewLabels(postgresLabelReviews{pool: pool}, reviewToken))
	mux.HandleFunc("/version", buildinfo.Handler("label-api"))
	log.Printf("label-api.buildinfo %s", buildinfo.Short())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := pool.Ping(r.Context()); err != nil {
			http.Error(w, "pg unreachable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})

	srv := newLabelAPIServer(*addr, mux)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		log.Println("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	log.Printf("label-api listening on %s", *addr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
}

// configureLabelReview prepares the review schema when a token is set. A
// schema failure (for example, the database role lacks CREATE permission)
// disables review only: label reads keep serving with reviewEnabled=false
// and the review endpoint answers 503, instead of taking label-api down.
func configureLabelReview(ctx context.Context, pool reviewSchemaDB, token string, ensure func(context.Context, reviewSchemaDB) error) (bool, string) {
	if len(token) < 32 {
		return false, token
	}
	if err := ensure(ctx, pool); err != nil {
		log.Printf("operator label review disabled: ensure operator_label_reviews schema: %v", err)
		return false, ""
	}
	return true, token
}

// handleGetLabels serves GET /entities/labels?entity_type=X&entity_id=Y.
//
// The Osprey worker stores labels in a PG table `entity_labels` with:
//   - entity_key: "{entity_type}/{entity_id}" (e.g. "SenderDID/did:plc:abc")
//   - labels: JSONB {"labels": {"label_name": {"status": 1, "reasons": {...}}}}
//
// The relay's OspreyEnforcer (ospreyenforce.go) expects:
//
//	{"labels": {"label_name": {"status": 1}}}
//
// We return the full JSONB from PG, which is a superset of what the enforcer reads.
type labelRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func handleGetLabels(pool labelRowQuerier, reviewEnabled ...bool) http.HandlerFunc {
	enabled := len(reviewEnabled) > 0 && reviewEnabled[0]
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		entityType := r.URL.Query().Get("entity_type")
		entityID := r.URL.Query().Get("entity_id")
		if entityType == "" || entityID == "" {
			http.Error(w, `{"error":"entity_type and entity_id are required"}`, http.StatusBadRequest)
			return
		}

		entityKey := entityType + "/" + entityID

		var labelsJSON []byte
		var revision string
		err := pool.QueryRow(r.Context(),
			`SELECT labels, xmin::text FROM entity_labels WHERE entity_key = $1`,
			entityKey,
		).Scan(&labelsJSON, &revision)

		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, pgx.ErrNoRows) {
			// No row = entity has no labels (not an error).
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"labels":{},"reviewEnabled":%t}`, enabled)
			return
		}
		if err != nil {
			http.Error(w, "labels unavailable", http.StatusServiceUnavailable)
			return
		}

		// Revision and capability are optional sidecars for operator review.
		// The JSONB column stores {"labels": {...}}, which is exactly what
		// the enforcer expects.
		var response map[string]json.RawMessage
		if err := json.Unmarshal(labelsJSON, &response); err != nil {
			http.Error(w, "invalid label state", http.StatusServiceUnavailable)
			return
		}
		response["revision"], _ = json.Marshal(revision)
		response["reviewEnabled"], _ = json.Marshal(enabled)
		_ = json.NewEncoder(w).Encode(response)
	}
}

// newLabelAPIServer constructs an *http.Server with conservative timeouts
// to mitigate slowloris and resource-exhaustion attacks.
func newLabelAPIServer(addr string, mux http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
