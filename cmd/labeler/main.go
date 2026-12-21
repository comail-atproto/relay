// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/scheduler"
	"github.com/comail-atproto/comail-relay/internal/server"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	"github.com/comail-atproto/comail-relay/pkg/config"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/obs"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

var (
	flagConfigPath = flag.String("config", "./state/config.json", "path to config file")
	flagInit       = flag.Bool("init", false, "initialize state directory and signing key, then exit")
)

func main() {
	// Use structured JSON for both slog and standard-library log calls.
	obs.SetupLogging("labeler")

	// Export traces when COMAIL_OTLP_ENDPOINT is set; always install propagation.
	shutdownTracing, terr := obs.SetupTracing(context.Background(), "labeler")
	if terr != nil {
		slog.Error("setup tracing", "err", terr)
		os.Exit(1)
	}
	defer func() { _ = shutdownTracing(context.Background()) }()

	flag.Parse()

	if *flagInit {
		if err := initState(*flagConfigPath); err != nil {
			slog.Error("init", "err", err)
			os.Exit(1)
		}
		return
	}

	cfg, err := config.Load(*flagConfigPath)
	if err != nil {
		slog.Error("load config", "err", err)
		os.Exit(1)
	}

	// Admin handlers require a non-empty token to enforce authentication.
	// Refuse to start without one, before registering any admin routes.
	if err := cfg.RequireAdminToken(); err != nil {
		slog.Error("refusing to start", "err", err)
		os.Exit(1)
	}

	network, err := newLabelerNetwork(cfg)
	if err != nil {
		slog.Error("configure labeler network", "err", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		slog.Error("create state dir", "err", err)
		os.Exit(1)
	}

	dbPath := cfg.StateDir + "/labels.sqlite"
	st, err := store.New(dbPath)
	if err != nil {
		slog.Error("open store", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	signer, err := label.NewSigner(cfg.SigningKeyPath)
	if err != nil {
		slog.Error("load signing key", "err", err)
		os.Exit(1)
	}
	log.Printf("labeler DID: %s", signer.DID())

	dnsVerifier := dns.NewVerifier(network.dns)
	domainVerifier := domain.NewVerifier(network.handles, network.dns)

	mgr := label.NewManager(signer, st, dnsVerifier, domainVerifier)

	if cfg.RelayReputationURL != "" {
		// Operator-configured relay admin listener reached over a private network;
		// ssrfguard blocks that CGNAT range by design, so pass a plain client.
		repClient := label.NewHTTPReputationClient(cfg.RelayReputationURL, cfg.RelayReputationToken, &http.Client{Timeout: 10 * time.Second})
		mgr.SetReputationQuerier(repClient)
		log.Printf("clean-sender: enabled, relay_url=%s", cfg.RelayReputationURL)
	} else {
		log.Printf("clean-sender: disabled (no relayReputationURL configured)")
	}

	// Limit /metrics to this service's series and standard process/Go collectors.
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		collectors.NewGoCollector(),
	)
	goSafe := newLabelerWorkerRunner(registry)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	goSafe("labeler.signal", func() {
		sig := <-sigCh
		log.Printf("received %s, shutting down", sig)
		cancel()
	})

	var consumer *jetstream.Consumer
	if cfg.JetstreamURL != "off" {
		cursor, err := st.GetCursor(ctx)
		if err != nil {
			slog.Error("get cursor", "err", err)
			os.Exit(1)
		}
		if cursor > 0 {
			log.Printf("resuming from cursor %d", cursor)
		}
		handler := func(att jetstream.ReceivedAttestation) error {
			return handleAttestation(ctx, st, mgr, att)
		}
		if network.fixture != nil {
			handler = network.fixture.filterAttestations(ctx, handler)
		}
		consumer = jetstream.NewConsumer(cfg.JetstreamURL, network.jetstream, handler)
		consumer.SetCursor(cursor)
	}

	srv := server.New(st, signer.DID())
	boot := &bootstrapper{
		client:     network.plcClient,
		pdsClient:  network.pdsClient,
		plcURL:     network.plcURL,
		fixture:    network.fixture,
		adminToken: cfg.AdminToken,
		store:      st,
		onAtt: func(att jetstream.ReceivedAttestation) error {
			return handleAttestation(ctx, st, mgr, att)
		},
	}
	// RequireAdminToken has checked the token used by every admin handler.
	rev := &reverifier{
		store:      st,
		manager:    mgr,
		adminToken: cfg.AdminToken,
	}
	// Account deletion revokes the DID and its labels.
	revoke := &revoker{
		store:      st,
		manager:    mgr,
		adminToken: cfg.AdminToken,
	}
	// Authenticated re-enrollment clears the revocation tombstone so new
	// attestations can be stored again.
	unrevoke := &unrevoker{
		store:      st,
		adminToken: cfg.AdminToken,
	}
	reconcileMetrics := scheduler.NewMetrics(registry)
	reputationMetrics := label.NewReputationMetrics(registry)
	mgr.SetReputationMetrics(reputationMetrics)

	log.Printf("labeler.buildinfo %s", buildinfo.Short())

	// Inherit the systemd socket so connections can queue across restarts.
	// Without socket activation, listen on cfg.ListenAddr.
	activatedListeners := systemdListeners()
	if err := validateActivation(activatedListeners); err != nil {
		slog.Error("systemd socket activation misconfigured", "err", err)
		os.Exit(1)
	}
	httpServer := &http.Server{
		Addr: cfg.ListenAddr,
		// Trace the whole request when tracing is configured.
		Handler:      newLabelerHandler(srv, registry, boot, rev, revoke, unrevoke),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	goSafe("labeler.http.serve", func() {
		if l := activatedListeners[fdNameLabeler]; l != nil {
			log.Printf("XRPC server serving socket-activated listener (%s)", cfg.ListenAddr)
			if err := httpServer.Serve(l); err != nil && err != http.ErrServerClosed {
				slog.Error("http server", "err", err)
				os.Exit(1)
			}
			return
		}
		log.Printf("XRPC server listening on %s", cfg.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("http server", "err", err)
			os.Exit(1)
		}
	})

	sched := scheduler.New(mgr, st, cfg.ReverifyInterval)
	sched.SetMetrics(reconcileMetrics)
	goSafe("labeler.reverify", func() {
		if err := sched.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("scheduler: %v", err)
		}
	})

	if cfg.RelayReputationURL != "" {
		reputation := scheduler.NewReputationScheduler(mgr, st, reputationMetrics)
		goSafe("labeler.reputation", func() {
			if err := reputation.Run(ctx); err != nil && ctx.Err() == nil {
				slog.Error("reputation scheduler stopped", "err", err)
			}
		})
	}

	// Start PLC tombstone-check scheduler. Negative or zero
	// interval disables it — emergency knob if PLC asks us to throttle
	// or if a labeler operator wants the checker off.
	if cfg.PLCTombstoneCheckInterval > 0 {
		tombstoneChecker := scheduler.NewTombstoneChecker(
			mgr, st,
			network.plcURL, network.plcClient,
			cfg.PLCTombstoneCheckInterval,
			cfg.PLCRequestDelay,
		)
		srv.SetPLCTombstoneStatsProvider(func() server.PLCTombstoneStats {
			s := tombstoneChecker.Stats()
			return server.PLCTombstoneStats{
				ChecksOK:         s.ChecksOK,
				ChecksTombstoned: s.ChecksTombstoned,
				ChecksErr:        s.ChecksErr,
				LastRunAt:        s.LastRunAt,
			}
		})
		log.Printf("plc-tombstone: scheduler enabled, interval=%s, request-delay=%s",
			cfg.PLCTombstoneCheckInterval, cfg.PLCRequestDelay)
		goSafe("labeler.plc_tombstone", func() {
			if err := tombstoneChecker.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("plc-tombstone: %v", err)
			}
		})
	} else {
		log.Printf("plc-tombstone: scheduler disabled (interval <= 0)")
	}

	// Recheck source records to catch revocations missed by the push queue.
	// An authoritative RecordNotFound removes the attestation and its labels.
	// DID documents can name untrusted destinations, so use the guarded PDS
	// client. A non-positive interval disables the checker.
	if cfg.PDSRecheckInterval > 0 {
		var resolveFixturePDS func(context.Context, string) (string, error)
		if network.fixture != nil {
			resolveFixturePDS = network.fixture.resolvePDS
		}
		pdsRecheck := scheduler.NewPDSRecordChecker(
			mgr, st,
			network.plcURL, network.pdsClient, resolveFixturePDS,
			cfg.PDSRecheckInterval,
			cfg.PDSRecheckRequestDelay,
		)
		log.Printf("pds-recheck: scheduler enabled, interval=%s, request-delay=%s",
			cfg.PDSRecheckInterval, cfg.PDSRecheckRequestDelay)
		goSafe("labeler.pds_recheck", func() {
			if err := pdsRecheck.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("pds-recheck: %v", err)
			}
		})
	} else {
		log.Printf("pds-recheck: scheduler disabled (interval <= 0)")
	}

	if consumer != nil {
		goSafe("labeler.jetstream", func() {
			if err := consumer.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("jetstream: %v", err)
			}
		})
		goSafe("labeler.cursor_save", func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := st.SetCursor(ctx, consumer.Cursor()); err != nil {
						log.Printf("save cursor: %v", err)
					}
				}
			}
		})
	}

	<-ctx.Done()

	// Graceful shutdown: close WebSockets first, then HTTP server
	srv.ShutdownWebSockets()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	httpServer.Shutdown(shutdownCtx)

	if consumer != nil {
		if err := st.SetCursor(context.Background(), consumer.Cursor()); err != nil {
			log.Printf("final cursor save: %v", err)
		}
	}

	log.Println("shutdown complete")
}

func initState(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Create default config if it doesn't exist
		// Use filepath.Dir to put config next to the config file's directory
		configDir := filepath.Dir(configPath)
		stateDir := filepath.Join(configDir, "state")
		if err := os.MkdirAll(stateDir, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(configPath, []byte("{}\n"), 0600); err != nil {
			return err
		}
		cfg, err = config.Load(configPath)
		if err != nil {
			return err
		}
	}

	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return err
	}

	if _, err := os.Stat(cfg.SigningKeyPath); os.IsNotExist(err) {
		log.Printf("generating signing key at %s", cfg.SigningKeyPath)
		if err := label.GenerateKey(cfg.SigningKeyPath); err != nil {
			return err
		}
	} else {
		log.Printf("signing key already exists at %s", cfg.SigningKeyPath)
	}

	signer, err := label.NewSigner(cfg.SigningKeyPath)
	if err != nil {
		return err
	}
	log.Printf("labeler DID: %s", signer.DID())
	log.Println("init complete")
	return nil
}

func handleAttestation(ctx context.Context, st *store.Store, mgr *label.Manager, att jetstream.ReceivedAttestation) error {
	switch att.Operation {
	case "create", "update":
		// Validate before storing — don't persist invalid data
		if err := label.ValidateAttestation(att.DID, att.Domain, att.DKIMSelectors); err != nil {
			log.Printf("jetstream: dropping invalid attestation did=%s validation_error_type=%T", loghash.ForLog(att.DID), err)
			return nil
		}
		// Every create or update makes the row due now. An unchanged enrollment
		// keeps its verification until the check finishes.
		storeAtt := &store.Attestation{
			DID:           att.DID,
			RKey:          att.RKey,
			Domain:        att.Domain,
			DKIMSelectors: att.DKIMSelectors,
			RelayMember:   att.RelayMember,
			CreatedAt:     time.Now().UTC(),
			Status:        "pending",
			NextCheckAt:   time.Time{}, // zero → '' → due now
		}
		if err := st.UpsertAttestation(ctx, storeAtt); err != nil {
			// Drop events for revoked DIDs and enrollments without
			// recreating state or reporting a consumer failure.
			if errors.Is(err, store.ErrDIDRevoked) || errors.Is(err, store.ErrDomainRevoked) {
				log.Printf("jetstream: dropping revoked attestation event did=%s domain=%s op=%s", loghash.ForLog(att.DID), att.Domain, att.Operation)
				return nil
			}
			return err
		}
		// Inline attempt for latency (the reconciler's 20s tick is the
		// correctness backstop). A failed inline attempt leaves the row due
		// for the next reconciler pass — the nudge above guarantees it.
		_, _, err := mgr.ProcessAttestation(ctx, storeAtt)
		if errors.Is(err, store.ErrAttestationChanged) {
			return nil
		}
		return err

	case "delete":
		return mgr.RemoveAttestation(ctx, att.DID, att.RKey)
	}
	return nil
}

// plcHandleResolver resolves a DID to its atproto handle via the PLC directory.
type plcHandleResolver struct {
	client *http.Client
}

func (r *plcHandleResolver) VerifyHandle(ctx context.Context, handle, did string) error {
	parsed, err := syntax.ParseHandle(handle)
	if err != nil {
		return err
	}
	directory := identity.BaseDirectory{HTTPClient: *r.client}
	resolved, err := directory.ResolveHandle(ctx, parsed)
	if err != nil {
		return err
	}
	if resolved.String() != did {
		return fmt.Errorf("%w: handle resolves to a different DID", domain.ErrProofAbsent)
	}
	return nil
}

func (r *plcHandleResolver) ResolveHandle(ctx context.Context, did string) (string, error) {
	url := publicPLCURL + "/" + neturl.PathEscape(did)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("plc lookup %s: %w", did, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("plc lookup %s: status %d", did, resp.StatusCode)
	}

	var doc struct {
		AlsoKnownAs []string `json:"alsoKnownAs"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", fmt.Errorf("plc decode %s: %w", did, err)
	}

	for _, aka := range doc.AlsoKnownAs {
		if strings.HasPrefix(aka, "at://") {
			return strings.TrimPrefix(aka, "at://"), nil
		}
	}
	return "", nil
}
