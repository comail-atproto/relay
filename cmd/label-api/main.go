// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"

	"github.com/jackc/pgx/v5/pgxpool"
)

type labelState struct {
	Status  int             `json:"status"`
	Reasons json.RawMessage `json:"reasons,omitempty"`
}

type labelsResponse struct {
	Labels map[string]labelState `json:"labels"`
}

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
	mux.HandleFunc("/entities/labels", handleGetLabels(pool))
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
func handleGetLabels(pool *pgxpool.Pool) http.HandlerFunc {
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
		err := pool.QueryRow(r.Context(),
			`SELECT labels FROM entity_labels WHERE entity_key = $1`,
			entityKey,
		).Scan(&labelsJSON)

		w.Header().Set("Content-Type", "application/json")

		if err != nil {
			// No row = entity has no labels (not an error).
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"labels":{}}`)
			return
		}

		// The JSONB column stores {"labels": {...}}, which is exactly what
		// the enforcer expects. Write it directly — no re-marshaling needed.
		w.WriteHeader(http.StatusOK)
		w.Write(labelsJSON)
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
