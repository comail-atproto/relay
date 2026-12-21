// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/obs"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/segmentio/kafka-go/sasl"
	"github.com/segmentio/kafka-go/sasl/plain"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// loadLoghashSalt reuses the instance's HMAC salt across restarts so
// redacted identities remain correlatable. A missing or short salt is
// replaced with 32 random bytes, written with mode 0600 on creation.
func loadLoghashSalt(stateDir string) error {
	path := filepath.Join(stateDir, "loghash.salt")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		loghash.SetSalt(b)
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		return err
	}
	loghash.SetSalt(b)
	log.Printf("loghash.salt: generated %s", path)
	return nil
}

func main() {
	// Route stdlib log calls through the process's JSON logger.
	obs.SetupLogging("relay")

	// Tracing is optional; W3C propagation is installed even without an exporter.
	shutdownTracing, err := obs.SetupTracing(context.Background(), "relay")
	if err != nil {
		slog.Error("setup tracing", "err", err)
		os.Exit(1)
	}
	defer func() { _ = shutdownTracing(context.Background()) }()

	// Handle offline admin commands before parsing server flags or opening listeners.
	if runAdminExportIfRequested() || runPIIReencryptIfRequested() {
		return
	}

	flag.Parse()
	if flag.NArg() != 0 {
		slog.Error("unknown Relay command")
		os.Exit(exitUsage)
	}

	// Measure startup milestones from this point to distinguish listener
	// delays from earlier initialization work.
	startTime := time.Now()

	log.Printf("relay.buildinfo %s", buildinfo.Short())

	cfg, err := loadConfig(*flagConfigPath)
	if err != nil {
		slog.Error("load config", "err", err)
		os.Exit(1)
	}

	var kafkaSASL sasl.Mechanism
	if cfg.KafkaUsername != "" {
		kafkaSASL = plain.Mechanism{Username: cfg.KafkaUsername, Password: cfg.kafkaPassword}
	}

	if cfg.AdminToken == "" {
		slog.Error("ADMIN_TOKEN is required (set in config or ADMIN_TOKEN env var)")
		os.Exit(1)
	}

	// Claim inherited listeners once, before spawning children. Without
	// activation, each server binds its configured address.
	activatedListeners := systemdListeners()
	// Reject partial activation before a fallback bind can leave a port unavailable.
	if err := validateActivationForConfig(activatedListeners, cfg); err != nil {
		slog.Error("systemd socket activation misconfigured", "err", err)
		os.Exit(1)
	}
	if len(activatedListeners) > 0 {
		names := make([]string, 0, len(activatedListeners))
		for n := range activatedListeners {
			names = append(names, n)
		}
		log.Printf("system.startup.socket_activation: inherited %d listener(s): %v", len(activatedListeners), names)
	}

	// Initialize contextual flags before starting the live override watcher.
	featureflags.Init(cfg.Features)

	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		slog.Error("create state dir", "err", err)
		os.Exit(1)
	}

	// Initialize hashing before any address-redacting logs so startup
	// and steady-state identities use the same salt.
	if err := loadLoghashSalt(cfg.StateDir); err != nil {
		slog.Error("loghash.salt", "err", err)
		os.Exit(1)
	}

	spoolDir := cfg.StateDir + "/spool"
	if err := os.MkdirAll(spoolDir, 0700); err != nil {
		slog.Error("create spool dir", "err", err)
		os.Exit(1)
	}

	dbPath := cfg.StateDir + "/relay.sqlite"
	var piiKey relaystore.PIIKey
	if raw := os.Getenv("RELAY_PII_KEY"); raw != "" {
		k, err := hex.DecodeString(raw)
		if err != nil || len(k) != 32 {
			slog.Error("RELAY_PII_KEY must be 64 hex chars (32 bytes AES-256)")
			os.Exit(1)
		}
		piiKey = relaystore.PIIKey(k)
	}

	// Resolve the sender allowlist once for both storage and warmup sending.
	// An unset environment value uses the default; a present empty value
	// explicitly disables all allowed sender domains.
	warmupOwnedSenderDomains := ownedSenderDomainsFromEnv()
	store, err := relaystore.NewWithOptions(dbPath, piiKey, relaystore.StoreOptions{
		OperatorWarmupDomains: warmupOwnedSenderDomains,
		AccountsDatabasePath:  cfg.AccountsDatabasePath,
		PIIMode:               relaystore.PIIMode(os.Getenv("RELAY_PII_MODE")),
	})
	if err != nil {
		slog.Error("open store", "err", err)
		os.Exit(1)
	}
	defer store.Close()
	var accounts relay.AccountReader = store
	dmarcRelayIPs := cfg.DMARCRelaySourceIPs
	if len(dmarcRelayIPs) == 0 && cfg.RelayPublicIP != "" {
		dmarcRelayIPs = []string{cfg.RelayPublicIP}
	}
	if err := store.SetDMARCRelaySourceIPs(dmarcRelayIPs); err != nil {
		slog.Error("configure DMARC relay source IPs", "err", err)
		os.Exit(1)
	}

	log.Printf("system.startup: domain=%s smtp_addr=%s inbound_addr=%s admin_addr=%s labeler_url=%s",
		cfg.Domain, cfg.SMTPAddr, cfg.InboundAddr, cfg.AdminAddr, cfg.LabelerURL)

	metricsRegistry := prometheus.NewRegistry()
	metricsRegistry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metricsRegistry.MustRegister(collectors.NewGoCollector())
	metrics := relay.NewMetrics(metricsRegistry)
	safetyMetrics := relay.NewSendingSafetyMetrics(metricsRegistry, store)
	if err := initializeProviderDeliveryHolds(context.Background(), store, metrics, os.Getenv("COMAIL_INITIAL_PROVIDER_DELIVERY_HOLDS")); err != nil {
		slog.Error("initialize provider delivery holds", "err", err)
		os.Exit(1)
	}
	relay.SetPanicRecorder(metrics)
	store.SetBusyRecorder(metrics)

	// Propagate tracing on the fail-closed labeler lookup.
	labelChecker := relay.NewLabelChecker(cfg.LabelerURL, &http.Client{
		Timeout:   10 * time.Second,
		Transport: otelhttp.NewTransport(http.DefaultTransport),
	})
	if cfg.LabelerURL == "" {
		log.Print("staging: labeler disabled")
	}
	if cfg.LabelerAdminURL != "" {
		// Admin RPCs need the internal labeler URL because public proxies
		// may reject /admin/ paths.
		labelChecker.SetAdminURL(cfg.LabelerAdminURL)
	} else if cfg.LabelerURL != "" && cfg.LabelerAdminToken != "" {
		log.Printf("config.labeler_admin_url_unset: admin RPCs will use LabelerURL=%q. If that URL fronts a public Caddy with /admin/* 404, deletes and relabel will silently fail.", cfg.LabelerURL)
	}
	if cfg.LabelerAdminToken != "" {
		labelChecker.SetAdminToken(cfg.LabelerAdminToken)
	}
	labelChecker.SetAdminCallsMetric(metrics.LabelerAdminCalls)
	// Probe the admin URL before serving traffic, with a five-second deadline.
	// A 404 fails startup; network failures leave startup available.
	if cfg.LabelerURL != "" && cfg.LabelerAdminToken != "" {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := labelChecker.ProbeAdminReachable(probeCtx); err != nil {
			probeCancel()
			slog.Error("config.labeler_admin_unreachable", "err", err)
			os.Exit(1)
		}
		probeCancel()
		log.Printf("config.labeler_admin_probe: ok")
	}

	// Sending uses global, hourly, and daily limits.
	rateLimiter := relay.NewRateLimiter(store, relay.RateLimiterConfig{
		DefaultHourlyLimit: cfg.HourlyLimit,
		DefaultDailyLimit:  cfg.DailyLimit,
		GlobalPerMinute:    cfg.GlobalPerMinute,
	})

	// The founder cutoff is resolved once at startup.
	log.Printf("relay.founder_cutoff=%s (frozen at startup)", relaystore.FoundingCutoff().Format(time.RFC3339))

	// Persist the unsubscribe signing key so old message links survive
	// restarts. Enable links only with a configured public base URL.
	mailTemplates, err := loadRelayMailTemplates(cfg)
	if err != nil {
		log.Fatalf("mail templates: %v", err)
	}
	var unsubscriber *relay.Unsubscriber
	if cfg.PublicBaseURL != "" {
		unsubKey, err := relay.LoadOrCreateUnsubKey(cfg.StateDir + "/unsub.key")
		if err != nil {
			slog.Error("load unsub key", "err", err)
			os.Exit(1)
		}
		unsubscriber = relay.NewUnsubscriber(unsubKey, store, cfg.PublicBaseURL)
		unsubscriber.SetMailTemplates(mailTemplates)
		log.Printf("unsubscribe.enabled: base_url=%s", cfg.PublicBaseURL)
	}

	// The operator DKIM signature routes feedback-loop complaints to the
	// pool's registration. Keep its persisted private keys out of staging;
	// only public DNS records are logged on first creation.
	var operatorKeys *relay.DKIMKeys
	if !cfg.IsStaging() {
		var operatorFirstBoot bool
		operatorKeys, operatorFirstBoot, err = relay.LoadOrCreateOperatorDKIMKeys(
			cfg.OperatorDKIMKeyPath, cfg.OperatorDKIMDomain, time.Now(),
		)
		if err != nil {
			slog.Error("load operator DKIM keys", "err", err)
			os.Exit(1)
		}
		log.Printf("operator_dkim.loaded: domain=%s selector=%s rsa_dns=%sr._domainkey.%s ed_dns=%se._domainkey.%s",
			cfg.OperatorDKIMDomain, operatorKeys.Selector,
			operatorKeys.Selector, cfg.OperatorDKIMDomain,
			operatorKeys.Selector, cfg.OperatorDKIMDomain)
		if operatorFirstBoot {
			log.Printf("operator_dkim.first_boot: publish these TXT records to DNS for %s:", cfg.OperatorDKIMDomain)
			log.Printf("operator_dkim.first_boot: name=%s._domainkey.%s value=%q",
				operatorKeys.RSASelectorName(), cfg.OperatorDKIMDomain, operatorKeys.RSADNSRecord())
			log.Printf("operator_dkim.first_boot: name=%s._domainkey.%s value=%q",
				operatorKeys.EdSelectorName(), cfg.OperatorDKIMDomain, operatorKeys.EdDNSRecord())
		}
	} else {
		log.Printf("staging: dkim setup disabled")
	}

	// Share one persisted key between outgoing VERP paths and incoming bounce
	// verification. SRS and VERP use disjoint token formats, so they share
	// srs.key. Staging leaves the signer nil and dispatches no mail.
	var verpSigner *relay.VERPSigner
	if !cfg.IsStaging() {
		verpKey, vErr := relay.LoadOrCreateUnsubKey(cfg.StateDir + "/srs.key")
		if vErr != nil {
			slog.Error("load verp/srs key", "err", vErr)
			os.Exit(1)
		}
		verpSigner = relay.NewVERPSigner(verpKey)
		log.Printf("verp_auth.signer_loaded: source=%s/srs.key", cfg.StateDir)
	}

	warmingCfg := relay.DefaultWarmingConfig()

	// Sentinel collects submission, bounce, and complaint events. Its tick
	// loop records alerts and tier transitions; suspensions require enforcement.
	sentinelReviewBase := cfg.AdminBaseURL
	if sentinelReviewBase == "" {
		sentinelReviewBase = cfg.PublicBaseURL
	}
	sentinelEngine := buildSentinelEngine(
		cfg.Sentinel, store, metricsRegistry, sentinelReviewBase,
		cfg.AlertNtfyTopicURL, os.Getenv("NTFY_ATMOS_TOKEN"),
	)
	// Only a running, enforcing Sentinel engine may replace bounce suspension.
	// Recovery failure must leave bounce protection enabled.
	bounceProcessor := relay.NewBounceProcessor(store, relay.DefaultBounceConfig()).
		WithSentinelEnforcement(sentinelEngine.EnforcementEnabled())

	var ospreyEnforcer *relay.OspreyEnforcer
	if cfg.OspreyURL != "" {
		ospreyEnforcer = relay.NewOspreyEnforcer(cfg.OspreyURL, &http.Client{
			Timeout:   5 * time.Second,
			Transport: otelhttp.NewTransport(http.DefaultTransport),
		})
		// Restore cached labels across restarts. Snapshot failure still leaves
		// uncached authorization fail-closed when Osprey cannot be reached.
		snapPath := filepath.Join(cfg.StateDir, "osprey-cache.json")
		ospreyEnforcer.SetSnapshotPath(snapPath)
		ospreyEnforcer.SetColdCacheRecorder(metrics)
		if n, err := ospreyEnforcer.LoadSnapshot(); err != nil {
			log.Printf("osprey.cache.load_error: %v", err)
		} else if n > 0 {
			log.Printf("osprey.cache.loaded: entries=%d path=%s", n, snapPath)
		}
		log.Printf("osprey.enforcer.enabled: url=%s fail_closed_cold=%v", cfg.OspreyURL, true)
	}

	var ospreyEmitter *osprey.Emitter
	if cfg.KafkaBroker != "" {
		ospreyEmitter = osprey.NewEmitter(cfg.KafkaBroker, kafkaSASL)
		ospreyEmitter.SetMetrics(&relay.EmitterMetricsAdapter{
			Emitted:    metrics.OspreyEventsEmitted,
			Failed:     metrics.OspreyEventsFailed,
			Spooled:    metrics.OspreyEventsSpooled,
			Replayed:   metrics.OspreyEventsReplayed,
			Dropped:    metrics.OspreyEventsDropped,
			SpoolDepth: metrics.OspreySpoolDepth,
		})
		// Spool failed Kafka writes so the replay worker can retry after an outage.
		spoolDir := filepath.Join(cfg.StateDir, "osprey-spool")
		if eventSpool, err := osprey.NewEventSpool(spoolDir, 0); err != nil {
			log.Printf("osprey.spool.disabled: error=%v — events will be lost on Kafka outages", err)
		} else {
			ospreyEmitter.SetSpool(eventSpool)
			log.Printf("osprey.spool.enabled: dir=%s", spoolDir)
		}
		metrics.OspreyDisabled.Set(0)
		// Close the emitter after the delivery queue wait during shutdown.
		log.Printf("osprey.enabled: broker=%s topic=osprey.actions_input", cfg.KafkaBroker)
	} else {
		ospreyEmitter = osprey.Noop()
		metrics.OspreyDisabled.Set(1)
		log.Printf("osprey.disabled: kafkaBroker not configured — relay events will not be propagated")
	}

	// Share storage between webhook event emission and the durable retry worker.
	webhookEmitter := webhooks.NewEmitter(store)
	memberHealthNotifier := webhooks.NewMemberHealthNotifier(webhookEmitter)
	store.SetMemberStateNotifier(memberHealthNotifier)
	webhookDispatcher := webhooks.New(store)

	warmupBreaker := relay.NewDestinationCircuitBreaker(relay.DefaultCircuitBreakerConfig())
	deliveryHandler := &deliveryResultHandler{
		store:           store,
		metrics:         metrics,
		ospreyEmitter:   ospreyEmitter,
		bounceProcessor: bounceProcessor,
		sentinel:        sentinelEngine,
		warmupBreaker:   warmupBreaker,
		webhookEmitter:  webhookEmitter,
	}
	queue := relay.NewQueue(deliveryHandler.Handle, func() relay.QueueConfig {
		qc := relay.DefaultQueueConfig()
		qc.RelayDomain = cfg.Domain
		qc.ProviderHoldGate = store
		return qc
	}())
	billingWorker, creditPolicy, err := cfg.CreditBilling.configure(store)
	if err != nil {
		log.Fatalf("configure credit billing: %v", err)
	}
	spool := relay.NewSpool(spoolDir)
	spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(context.Background(), id)
	})
	spool.SetRejectedMessageDeleter(func(id int64) error {
		return store.DeleteRejectedMessage(context.Background(), id)
	})
	queue.SetSpool(spool)
	queue.SetMetrics(metrics)

	// Remove queued rows whose credit batch never committed before loading
	// the spool. Their .credit files are discarded below; deleting the rows
	// first keeps the orphan worker from marking them failed forever.
	if err := store.CleanupUnacceptedCreditBatchMessages(context.Background()); err != nil {
		log.Fatalf("spool.credit_batch_cleanup: %v", err)
	}
	// Recover pending deliveries from the durable spool. Fail startup
	// rather than serve with a partially recovered spool: a transient
	// credit-acceptance read error must retry recovery on restart instead
	// of stranding accepted .credit mail in a running process.
	if reloaded, err := queue.LoadSpool(); err != nil {
		log.Fatalf("spool.reload: %v", err)
	} else if reloaded > 0 {
		log.Printf("spool.reload: recovered %d queued messages", reloaded)
	}

	submissions := &submissionHandler{
		store:          store,
		accounts:       accounts,
		queue:          queue,
		metrics:        metrics,
		rateLimiter:    rateLimiter,
		creditPolicy:   creditPolicy,
		labelChecker:   labelChecker,
		ospreyEnforcer: ospreyEnforcer,
		ospreyEmitter:  ospreyEmitter,
		memberHealth:   memberHealthNotifier,
		unsubscriber:   unsubscriber,
		operatorKeys:   operatorKeys,
		verpSigner:     verpSigner,
		dkimDNSCache:   relay.NewDKIMDNSCache(5 * time.Minute),
		smtpDNSGate:    relay.NewDNSGate(relay.DNSGateConfig{Verifier: dns.NewVerifier(net.DefaultResolver)}),
		cfg:            cfg,
		warmingCfg:     warmingCfg,
		sentinel:       sentinelEngine,
		// Use the same stored pause state for member submission and warmup.
		domainPauseCheck: func(ctx context.Context, domain string) (bool, string, error) {
			_, reason, paused, err := store.GetDomainPauseInfo(ctx, domain)
			return paused, reason, err
		},
		// HTTP auth failures use SMTP's limit and window with an independent
		// budget. clientIP uses the TCP peer, not untrusted forwarded headers.
		authThrottle: relay.NewAuthFailureThrottle(relay.AuthFailureLimit, relay.AuthFailureWindow, nil),
	}
	// Service-auth sending requires a configured relay DID. Resolve token
	// issuers through the SSRF guard because their did:web hosts are
	// attacker-controlled; an unwired verifier leaves the endpoint disabled.
	if cfg.ServiceDID != "" {
		submissions.serviceAuth = serviceauth.NewVerifier(cfg.ServiceDID,
			serviceauth.NewHTTPDIDResolver(ssrfguard.NewClient(10*time.Second), ""), store)
		log.Printf("xrpc_send.enabled: service_did=%s", cfg.ServiceDID)
	}
	if err := submissions.configurePDSSubmission(cfg); err != nil {
		slog.Error("configure PDS submission", "err", err)
		os.Exit(1)
	}
	if err := submissions.configureInboxAliasSender(cfg); err != nil {
		slog.Error("configure Inbox alias senders", "err", err)
		os.Exit(1)
	}
	if err := submissions.configureInboxLocalDelivery(cfg); err != nil {
		slog.Error("configure Inbox local delivery", "err", err)
		os.Exit(1)
	}
	if err := submissions.configureInboxDomainSigning(cfg); err != nil {
		slog.Error("configure Inbox domain signing", "err", err)
		os.Exit(1)
	}

	if submissions.inboxDomainSigning != nil {
		defer submissions.inboxDomainSigning.Close()
	}
	memberLookup := submissions.Lookup
	sendCheck := submissions.Check
	onAccept := submissions.Accept

	// Inbound processing receives its FBL notifier after the admin API
	// has been constructed.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if ospreyEnforcer != nil {
		relay.GoSafe("metrics.osprey_safety", func() {
			safetyMetrics.RunOsprey(ctx, ospreyEnforcer)
		})
	}
	apps, err := newApplicationServices(cfg)
	if err != nil {
		log.Fatalf("application routing configuration rejected: %v", err)
	}
	defer apps.Close()
	inbound := setupInboundServer(inboundDeps{
		apps:            apps,
		cfg:             cfg,
		lifecycle:       ctx,
		store:           store,
		accounts:        accounts,
		metrics:         metrics,
		ospreyEmitter:   ospreyEmitter,
		bounceProcessor: bounceProcessor,
		sentinel:        sentinelEngine,
		webhookEmitter:  webhookEmitter,
		verpSigner:      verpSigner,
		operatorKeys:    operatorKeys,
	})
	inboundServer := inbound.Server

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	relay.GoSafe("signal.shutdown", func() {
		sig := <-sigCh
		log.Printf("received %s, shutting down", sig)
		cancel()
	})

	// Watch the relay-private overrides file; an absent file leaves the
	// configured base flags in effect. Web reads the snapshot through admin APIs.
	featureflags.StartOverridesWatcher(ctx, filepath.Join(cfg.StateDir, flagOverridesFilename), 0)

	// Recover tick panics through GoSafe. Stop the engine during shutdown
	// to wait for any in-flight tick.
	relay.GoSafe("sentinel.tick", func() {
		sentinelEngine.Start(ctx)
	})

	// Evaluate every domain against the default bounce and complaint thresholds.
	domainPauseEvaluator := relay.NewDomainPauseEvaluator(relay.DomainPauseConfig{
		Store:   store,
		Metrics: metrics,
		// A zero complaint threshold selects the evaluator's default.
	})
	domainPauseEvaluator.Start(ctx)
	log.Printf("domain_pause.evaluator_started")

	if cfg.LabelerURL != "" {
		// Report drift without altering attestations.
		attestationDrift := relay.NewAttestationDriftReconciler(relay.AttestationDriftConfig{
			Store:    store,
			Labels:   labelChecker,
			Metrics:  metrics,
			Interval: time.Duration(cfg.AttestationDriftIntervalMinutes) * time.Minute,
		})
		attestationDrift.Start(ctx)
		log.Printf("attestation_drift.reconciler_started: interval=%v", attestationDrift.Interval())
	}

	// Reload TLS certificates for STARTTLS without restarting. An unavailable
	// certificate leaves SMTP running without STARTTLS.
	var tlsConfig *tls.Config
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		reloader, err := relay.NewCertReloader(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Printf("system.tls_unavailable: error=%v (SMTP will run without STARTTLS until cert is provisioned)", err)
		} else {
			tlsConfig = &tls.Config{
				GetCertificate: reloader.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			}
			log.Printf("system.tls_loaded: cert=%s key=%s reloader=auto", cfg.TLSCertFile, cfg.TLSKeyFile)
		}
	}

	smtpServer := relay.NewSMTPServer(relay.SMTPConfig{
		ListenAddr:          cfg.SMTPAddr,
		Domain:              cfg.Domain,
		MemberStatusBaseURL: cfg.PublicBaseURL,
		TLSConfig:           tlsConfig,
		LookupSigningKeys:   store.GetOwnedMemberDomainSigningKeys,
	}, memberLookup, sendCheck, onAccept)
	// Refresh account safety state on MAIL FROM without reparsing DKIM
	// or reloading API keys. Repeated MAIL/RSET cycles must not amplify
	// authenticated clients' CPU cost.
	smtpServer.SetAccountClassLookup(submissions.LookupAccountClass)
	smtpServer.SetRecipientCheck(submissions.CheckRecipient)
	smtpServer.SetMetrics(metrics)
	smtpServer.SetDNSGate(submissions.smtpDNSGate)
	// Update last-used timestamps synchronously with a two-second deadline.
	// Timestamp failures are logged but must not reject the SMTP session.
	smtpServer.SetOnAuthSuccess(func(did, domain, keyID string) {
		stampCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// New keys identify their api_keys row; the legacy hash fallback
		// updates the domain timestamp instead.
		if keyID != "" {
			if err := store.UpdateAPIKeyLastUsed(stampCtx, keyID); err != nil {
				log.Printf("smtp.api_key_last_used.update_error: did=%s key_id=%s error=%v", did, keyID, err)
			}
			return
		}
		if err := store.UpdateDomainAPIKeyLastUsed(stampCtx, domain); err != nil {
			log.Printf("smtp.api_key_last_used.update_error: did=%s domain=%s error=%v", did, domain, err)
		}
	})

	if !cfg.IsStaging() {
		relay.GoSafe("smtp.serve", func() {
			if l := activatedListeners[fdNameSubmission]; l != nil {
				log.Printf("SMTP server serving socket-activated listener (%s)", cfg.SMTPAddr)
				if err := smtpServer.ServeListener(l); err != nil {
					log.Printf("smtp server: %v", err)
				}
				return
			}
			log.Printf("SMTP server listening on %s", cfg.SMTPAddr)
			if err := smtpServer.ListenAndServe(); err != nil {
				log.Printf("smtp server: %v", err)
			}
		})
		log.Printf("system.startup.smtp_launched: elapsed=%s addr=%s",
			time.Since(startTime).Round(time.Millisecond), cfg.SMTPAddr)
	} else {
		log.Printf("staging: smtp listener disabled")
	}

	spfChecker := relay.NewSPFChecker(cfg.Domain, "", nil)

	// OAuth proves DID ownership; the separate DNS verifier establishes
	// control of the sending domain.
	// Resolve handles and DIDs through an SSRF-guarded client so
	// attacker-controlled identifiers cannot reach private addresses.
	didResolver := relay.NewDIDResolver(ssrfguard.NewClient(10*time.Second), "")
	// Share live domain authorization across submission, test and warmup
	// sends, queue release, and the UI. Do not cache positive control
	// checks: the next submission or release must observe control loss.
	senderDomainControlVerifier := domain.NewSenderVerifier(
		relay.HandleResolverAdapter{R: didResolver},
		net.DefaultResolver,
	)
	submissions.domainControlVerifier = senderDomainControlVerifier
	memberSafetyPolicyCheck := authoritativeMemberSafetyPolicyCheck(accounts, ospreyEnforcer, memberSafetyPolicyDeps{
		labels: labelChecker, domainControlCheck: submissions.senderDomainControlErr,
	})
	queue.SetReleaseAuthorizer(submissions.releaseAuthorizer(memberSafetyPolicyCheck))

	// Only the authentication authority receives the operator signing key.
	dashSessionIssuer, dashSessionVerifier, err := loadOperatorSessionAuth(cfg)
	if err != nil {
		log.Fatalf("operator session configuration: %v", err)
	}

	adminDependencies := adminDeps{
		apps:                     apps,
		ctx:                      ctx,
		cfg:                      cfg,
		store:                    store,
		accounts:                 accounts,
		metrics:                  metrics,
		metricsRegistry:          metricsRegistry,
		queue:                    queue,
		labelChecker:             labelChecker,
		spfChecker:               spfChecker,
		invalidateDKIMDNS:        submissions.dkimDNSCache.Invalidate,
		operatorKeys:             operatorKeys,
		mailTemplates:            mailTemplates,
		verpSigner:               verpSigner,
		memberLookup:             memberLookup,
		bindFBLNotifier:          inbound.SetFBLNotifier,
		bindDMARCAlertNotifier:   inbound.SetDMARCAlertNotifier,
		didResolver:              didResolver,
		sentinel:                 sentinelEngine,
		warmupBreaker:            warmupBreaker,
		warmupOwnedSenderDomains: warmupOwnedSenderDomains,
		sessionVerifier:          dashSessionVerifier,
		sessionIssuer:            dashSessionIssuer,
		ospreyEnforcer:           ospreyEnforcer,
		operatorSendingGates:     submissions.operatorSendingGates,
		memberSafetyPolicyCheck:  memberSafetyPolicyCheck,
	}
	adminDependencies.inboxDomainProvisionToken = submissions.inboxDomainProvisionToken
	adminDependencies.inboxDomainProvisionAuthorizer = func(ctx context.Context, did, domain, claim string) error {
		return submissions.authorizeInboxDomainSigning(ctx, did, domain, claim, "provision")
	}
	adminServer, adminAPI, _, applicationRuntime := setupAdminServer(adminDependencies)
	applicationServers, err := startApplicationAuthorities(adminDependencies, applicationRuntime, activatedListeners)
	if err != nil {
		log.Fatalf("application authority setup: %v", err)
	}
	log.Printf("system.startup.admin_launched: elapsed=%s addr=%s",
		time.Since(startTime).Round(time.Millisecond), cfg.AdminAddr)

	public := setupPublicServer(publicDeps{
		cfg:           cfg,
		adminAPI:      adminAPI,
		unsubscriber:  unsubscriber,
		store:         store,
		metrics:       metrics,
		tlsConfig:     tlsConfig,
		submissions:   submissions,
		httpsListener: activatedListeners[fdNameHTTPS],
	})
	log.Printf("system.startup.public_launched: elapsed=%s addr=%s",
		time.Since(startTime).Round(time.Millisecond), cfg.PublicAddr)

	// Do not bind inbound SMTP or process real mail in staging.
	if !cfg.IsStaging() {
		relay.GoSafe("inbound.serve", func() {
			if l := activatedListeners[fdNameInbound]; l != nil {
				log.Printf("inbound SMTP server serving socket-activated listener (%s)", cfg.InboundAddr)
				if err := inboundServer.ServeListener(l); err != nil {
					log.Printf("inbound smtp server: %v", err)
				}
				return
			}
			log.Printf("inbound SMTP server listening on %s", cfg.InboundAddr)
			if err := inboundServer.ListenAndServe(); err != nil {
				log.Printf("inbound smtp server: %v", err)
			}
		})
		// Probe the public MX with a signed VERP canary. Its reserved recipient
		// records the result before any member or reputation side effects.
		verpCanary := relay.NewVERPCanary(relay.VERPCanaryConfig{
			Signer: verpSigner,
			Domain: cfg.Domain,
		})
		relay.GoSafe("verp_canary.run", func() {
			verpCanary.Run(ctx)
		})
		log.Printf("verp_canary.enabled: domain=%s via=public_mx", cfg.Domain)
	} else {
		log.Printf("staging: inbound smtp listener disabled")
	}

	// Do not run delivery in staging, even if messages exist in the spool.
	// Close queueDone there so shutdown cannot wait on an unstarted scheduler.
	queueDone := make(chan struct{})
	if !cfg.IsStaging() {
		relay.GoSafe("queue.run", func() {
			defer close(queueDone)
			if err := queue.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("delivery queue: %v", err)
			}
		})
	} else {
		log.Printf("staging: delivery scheduler disabled")
		close(queueDone)
	}

	// Persist Kafka rule results locally for the admin UI. No broker
	// configuration disables this consumer.
	var eventsConsumer *relay.OspreyEventConsumer
	if cfg.KafkaBroker != "" {
		options := ospreyEventConsumerOptions(metrics, memberHealthNotifier, ospreyEnforcer)
		options = append(options, relay.WithConsumerSASL(kafkaSASL))
		eventsConsumer = relay.NewOspreyEventConsumer(cfg.KafkaBroker, store, options...)
		relay.GoSafe("events.consumer", func() {
			if err := eventsConsumer.Run(ctx); err != nil && ctx.Err() == nil {
				// Partition offsets must not collide with global audit ordering.
				// Exit on an unsafe topology instead of projecting incorrect member actions.
				log.Fatalf("relay_events.consumer: %v", err)
			}
		})
		log.Printf("relay_events.enabled: broker=%s topic=%s", cfg.KafkaBroker, relay.OspreyOutputTopic)
	}

	relay.GoSafe("webhooks.dispatcher", func() {
		webhookDispatcher.Run(ctx)
	})
	log.Printf("webhooks.dispatcher.enabled")

	if cfg.LabelerURL != "" {
		// Retry label revocation durably with backoff; expose queue depth
		// and age so a labeler outage remains visible.
		revokeWorker := relay.NewRevokeWorker(relay.RevokeWorkerConfig{
			Store:  store,
			Client: labelChecker,
		})
		revokeWorker.SetMetrics(metrics.PendingRevocations, metrics.PendingRevocationOldestSeconds)
		relay.GoSafe("revoke.worker", func() {
			revokeWorker.Run(ctx)
		})
		log.Printf("revoke.worker.enabled")

		// Retry unrevocation durably so re-enrollment can recover after
		// a labeler outage.
		unrevokeWorker := relay.NewUnrevokeWorker(relay.UnrevokeWorkerConfig{
			Store:  store,
			Client: labelChecker,
		})
		unrevokeWorker.SetMetrics(metrics.PendingUnrevocations, metrics.PendingUnrevocationOldestSeconds)
		relay.GoSafe("unrevoke.worker", func() {
			unrevokeWorker.Run(ctx)
		})
		log.Printf("unrevoke.worker.enabled")
	}

	// Deliver inbound webhooks with signatures, durable retries, and
	// terminal-row cleanup. Resolve and pin destinations through the SSRF
	// guard at dial time and disable redirects.
	inboundWebhookWorker := relay.NewInboundWebhookWorker(relay.InboundWebhookWorkerConfig{
		Store:       store,
		Accounts:    accounts,
		RelayDomain: cfg.Domain,
	})
	inboundWebhookWorker.SetMetrics(
		metrics.InboundWebhookQueueDepth,
		metrics.InboundWebhookOldestSeconds,
		metrics.InboundWebhookDeliveredTotal,
		metrics.InboundWebhookFailedTotal,
		metrics.InboundWebhookDeadLetterTotal,
	)
	relay.GoSafe("inbound_webhook.worker", func() {
		inboundWebhookWorker.Run(ctx)
	})
	log.Printf("inbound_webhook.worker.enabled")

	if billingWorker != nil {
		relay.GoSafe("credit_billing.worker", func() { billingWorker.Run(ctx) })
	}
	startBackgroundWorkers(workerDeps{
		ctx:             ctx,
		cfg:             cfg,
		store:           store,
		metrics:         metrics,
		ospreyEnforcer:  ospreyEnforcer,
		ospreyEmitter:   ospreyEmitter,
		rateLimiter:     rateLimiter,
		labelChecker:    labelChecker,
		memberHashCache: inbound.MemberHashCache,
		spool:           spool,
	})

	<-ctx.Done()

	// Share one 20-second deadline across SMTP and HTTP drains. Bound
	// the delivery queue wait separately; spooled work can resume after restart.
	const (
		shutdownTimeout   = 20 * time.Second
		queueDrainTimeout = 15 * time.Second
	)
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer shutdownCancel()

	// Drain active SMTP sessions using the shared absolute deadline.
	// go-smtp Close after Shutdown does not reap remaining connections;
	// process exit closes those stragglers. The inbound Close call still
	// releases its rate limiter.
	if err := smtpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("relay.shutdown: submission drain incomplete after %s (stragglers severed on exit): %v", shutdownTimeout, err)
	}
	smtpServer.Close()
	if err := inboundServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("relay.shutdown: inbound drain incomplete after %s (stragglers severed on exit): %v", shutdownTimeout, err)
	}
	inboundServer.Close()
	for _, server := range applicationServers {
		_ = server.Shutdown(shutdownCtx)
	}
	adminServer.Shutdown(shutdownCtx)
	if public.Server != nil {
		public.Server.Shutdown(shutdownCtx)
	}
	if public.HTTPServer != nil {
		public.HTTPServer.Shutdown(shutdownCtx)
	}
	// Close the consumer to unblock ReadMessage.
	if eventsConsumer != nil {
		if err := eventsConsumer.Close(); err != nil {
			log.Printf("relay_events.consumer.close: error=%v", err)
		}
	}

	// Wait at most 15 seconds for delivery callbacks before closing their
	// Kafka emitter. Pending spool entries remain available after restart.
	if !waitForQueueDrain(queueDone, queueDrainTimeout) {
		log.Printf("relay.shutdown: outbound queue drain exceeded %s; deferring remaining deliveries to spool (resume on next boot)", queueDrainTimeout)
	}
	// After the queue wait, stop Sentinel and wait for its current tick.
	sentinelEngine.Stop()
	if ospreyEmitter.Enabled() {
		if err := ospreyEmitter.Close(); err != nil {
			log.Printf("osprey.emitter.close: error=%v", err)
		}
	}

	log.Printf("shutdown complete (queue depth: %d)", queue.Depth())
}

func ospreyEventConsumerOptions(metrics relay.ConsumerMetrics, notifier relay.PolicyTransitionNotifier, enforcer *relay.OspreyEnforcer) []func(*relay.OspreyEventConsumer) {
	opts := []func(*relay.OspreyEventConsumer){
		relay.WithConsumerMetrics(metrics),
		relay.WithPolicyTransitionNotifier(notifier),
	}
	if enforcer != nil {
		opts = append(opts, relay.WithPolicyMutationProjector(enforcer))
	}
	return opts
}

// waitForQueueDrain bounds the shutdown wait without cancelling deliveries.
// A slow SMTP client may keep running until process exit; pending spool
// entries resume on the next boot.
func waitForQueueDrain(done <-chan struct{}, timeout time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
