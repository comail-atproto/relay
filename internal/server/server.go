// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/comail-atproto/comail-relay/internal/store"
)

const (
	maxWebSocketConns = 100
	maxBackfillLabels = 10000
)

// PLCTombstoneStats is the subset of internal/scheduler.TombstoneStats
// the metrics endpoint needs. Defining the interface here (rather than
// importing scheduler) avoids a server→scheduler import cycle when the
// scheduler grows to depend on label, which depends on store, which is
// where Server lives via internal/server.
type PLCTombstoneStats struct {
	ChecksOK         int64
	ChecksTombstoned int64
	ChecksErr        int64
	LastRunAt        time.Time // zero if the checker has never run
}

// Server handles XRPC endpoints for the labeler.
type Server struct {
	store      *store.Store
	labelerDID string
	mux        *http.ServeMux
	wsConns    atomic.Int64

	// The PLC stats provider may be installed after scrapes begin. The mutex
	// protects the callback; the callback itself returns a safe stats snapshot.
	plcStatsMu        sync.RWMutex
	plcTombstoneStats func() PLCTombstoneStats

	// WebSocket connection tracking for graceful shutdown
	wsMu      sync.Mutex
	wsTracked map[*websocket.Conn]struct{}
}

// SetPLCTombstoneStatsProvider wires a concurrency-safe PLC stats source into
// metrics. Passing nil disables those series. It may be called while serving.
func (s *Server) SetPLCTombstoneStatsProvider(fn func() PLCTombstoneStats) {
	s.plcStatsMu.Lock()
	defer s.plcStatsMu.Unlock()
	s.plcTombstoneStats = fn
}

// New creates a labeler XRPC server.
func New(s *store.Store, labelerDID string) *Server {
	srv := &Server{
		store:      s,
		labelerDID: labelerDID,
		mux:        http.NewServeMux(),
		wsTracked:  make(map[*websocket.Conn]struct{}),
	}
	srv.mux.HandleFunc("/xrpc/com.atproto.label.queryLabels", srv.handleQueryLabels)
	srv.mux.HandleFunc("/xrpc/com.atproto.label.subscribeLabels", srv.handleSubscribeLabels)
	srv.mux.HandleFunc("/xrpc/email.atmos.getVerificationStatus", srv.handleGetVerificationStatus)
	srv.mux.HandleFunc("/healthz", srv.handleHealthz)
	registry := prometheus.NewRegistry()
	registry.MustRegister(srv.MetricsCollector())
	srv.mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return srv
}

// Handler returns the HTTP handler for this server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(w, "database unreachable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok\n"))
}

func (s *Server) trackConn(conn *websocket.Conn) {
	s.wsMu.Lock()
	s.wsTracked[conn] = struct{}{}
	s.wsMu.Unlock()
}

func (s *Server) untrackConn(conn *websocket.Conn) {
	s.wsMu.Lock()
	delete(s.wsTracked, conn)
	s.wsMu.Unlock()
}

// ShutdownWebSockets sends close frames to all active WebSocket connections
// and waits briefly for them to acknowledge.
func (s *Server) ShutdownWebSockets() {
	s.wsMu.Lock()
	conns := make([]*websocket.Conn, 0, len(s.wsTracked))
	for c := range s.wsTracked {
		conns = append(conns, c)
	}
	s.wsMu.Unlock()

	closeMsg := websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down")
	for _, c := range conns {
		c.WriteControl(websocket.CloseMessage, closeMsg, time.Now().Add(2*time.Second))
		c.Close()
	}
}
