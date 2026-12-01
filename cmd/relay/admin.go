// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Admin server setup owns authenticated machine APIs, queue workers and
// delivery controls. Browser administration is served by the optional Operator.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/config"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// adminDeps gathers everything setupAdminServer needs from main().
type adminDeps struct {
	apps            *applicationServices
	ctx             context.Context
	cfg             *RelayConfig
	store           *relaystore.Store
	accounts        relay.AccountReader
	metrics         *relay.Metrics
	metricsRegistry *prometheus.Registry
	queue           *relay.Queue
	labelChecker    *relay.LabelChecker
	spfChecker      *relay.SPFChecker
	operatorKeys    *relay.DKIMKeys
	mailTemplates   *relay.MailTemplateSet
	// verpSigner produces the authenticated VERP Return-Path for
	// relay-originated warmup sends (chainlink #1370 C2 / #1087). Same
	// signer as the inbound verifier so warmup bounces round-trip.
	verpSigner      *relay.VERPSigner
	memberLookup    relay.MemberLookupFunc
	bindFBLNotifier func(fblNotifierFunc)
	// bindDMARCAlertNotifier installs the operator notify.Sender on the
	// DMARC alerter. Same late-binding pattern as bindFBLNotifier: the
	// inbound server was wired before notify.Sender existed, so this
	// setter closes the loop once setupAdminServer constructs it. Nil
	// when notifications are disabled, in which case binding is a no-op.
	bindDMARCAlertNotifier func(relay.DMARCNotifier)
	// didResolver is the same DID→handle resolver wired into the OAuth
	// callback path. Optional; when nil the admin members list silently
	// drops the handle column. Shared so resolution caches can converge.
	didResolver *relay.DIDResolver
	// sentinel backs the /admin/sentinel/{did} inspection endpoint.
	// Nil-safe: the handler short-circuits on a nil engine to surface
	// "disabled" cleanly.
	sentinel *sentinel.Engine
	// warmupBreaker is shared between the delivery handler (writes) and
	// the warmup sender (reads) so bouncing destinations are skipped.
	warmupBreaker *relay.DestinationCircuitBreaker
	// warmupOwnedSenderDomains is the same deployment-scoped exact allowlist
	// wired into relaystore before startup. Keeping it in deps prevents the
	// sender from consulting a separate or broader configuration source.
	warmupOwnedSenderDomains []string
	// Operator sessions use the authority's private key; member keys cannot
	// authenticate this listener. Missing verification denies operator access.
	sessionVerifier *sessions.Verifier
	sessionIssuer   *sessions.Issuer
	// ospreyEnforcer is the exact policy provider used by SMTP submission;
	// wiring it into /member/status prevents the status API from claiming an
	// account is clear while the send path is blocked by Osprey.
	ospreyEnforcer *relay.OspreyEnforcer
	// memberSafetyPolicyCheck is the production-composed account, label, and
	// live sender-domain authorization gate shared with queue release.
	memberSafetyPolicyCheck func(context.Context, string, string) error
}

// setupAdminServer wires the admin API + UI + mux + listener goroutine.
// Returns the running http.Server (for shutdown) and the constructed
// *admin.API. The admin server goroutine is started before return; the
// returned server is solely for Shutdown() at process exit.
func setupAdminServer(deps adminDeps) (*http.Server, *admin.API, *http.ServeMux, *admincontrol.Runtime) {
	cfg := deps.cfg
	store := deps.store
	metrics := deps.metrics
	queue := deps.queue
	operatorKeys := deps.operatorKeys
	ctx := deps.ctx

	// Start admin API (includes /metrics endpoint)
	adminAPI := admin.NewComplete(store, cfg.AdminToken, cfg.Domain, deps.labelChecker, deps.spfChecker)
	adminAPI.SetDeliveryReviewQueue(deps.queue)
	adminAPI.SetAccountsOrigin(cfg.BuildConsoleBaseURL)
	configureConsoleDomainPolicy(adminAPI, cfg, deps.labelChecker, deps.didResolver)
	adminAPI.SetStagingSignupFixture(cfg.IsStaging(), cfg.StagingSignupFixtureDID, stagingSignupConsoleAdmission)
	adminAPI.SetBounceReportingService(newMemberBounceReporting(store, cfg.StateDir, cfg.Features))
	adminAPI.SetTrustSignalProvider(deps.sentinel)
	if deps.ospreyEnforcer != nil {
		adminAPI.SetSafetyPolicyProvider(deps.ospreyEnforcer)
	}
	// Dual-token rotation slot. When ADMIN_TOKEN_PREV is set, requireAuth
	// accepts EITHER value (constant-time compared against both) so an
	// operator can ship a new primary token while keeping the old one
	// briefly valid for downstream consumer updates. Empty string is a
	// no-op (the default — single-token mode).
	if cfg.AdminToken != "" && cfg.SessionSecretFile != "" {
		_, verifier := loadSessionAuth(cfg)
		configureAdminTokenRotation(adminAPI, cfg.AdminToken, cfg.AdminTokenPrev, verifier)
		if cfg.BuildersMembershipSecretFile != "" {
			secret, err := os.ReadFile(cfg.BuildersMembershipSecretFile)
			if err != nil {
				log.Fatalf("builders membership key unavailable: %v", err)
			}
			adminAPI.SetBuildersMembershipSecret([]byte(strings.TrimSpace(string(secret))))
		}
	} else {
		adminAPI.SetPrevAdminToken(cfg.AdminTokenPrev)
	}
	// Migration-endpoint gate. Default-off — the encryption-rotation
	// handlers return 404 unless an operator explicitly opted in via
	// ENABLE_MIGRATION_ENDPOINTS=true for the duration of the migration
	// window. Hides the endpoints from probing scans the rest of the time.
	adminAPI.SetMigrationEndpointsEnabled(cfg.EnableMigrationEndpoints)
	// Register the operator DKIM copy-paste view. Admin-token-authenticated
	// (same as the rest of /admin/*), private-only via the admin mux bind.
	if operatorKeys != nil {
		adminAPI.SetOperatorDKIM(operatorKeys, cfg.OperatorDKIMDomain)
	}

	// Operator notification webhook. Pluggable per deployment — the
	// operator brings their own sink (Slack/Matrix/ntfy/etc.). Empty
	// URL disables notifications; SetNotifier tolerates a nil sender.
	// Validate scheme/host at startup so a misconfig fails fast rather
	// than silently posting credentials over plaintext or to file://.
	if err := config.ValidateWebhookURL(cfg.OperatorWebhookURL); err != nil {
		log.Fatalf("invalid operatorWebhookURL: %v", err)
	}
	webhookReviewBase := cfg.AdminBaseURL
	if webhookReviewBase == "" {
		webhookReviewBase = cfg.PublicBaseURL
	}
	if notifier := notify.NewSender(cfg.OperatorWebhookURL, cfg.OperatorWebhookSecret); notifier != nil {
		adminAPI.SetNotifier(notifier)
		// Log host only — Slack/Discord/Matrix incoming webhooks carry
		// authorization material in the URL path, so the full URL must
		// not land in journald.
		log.Printf("notify.enabled: host=%s signed=%v", loghash.RedactURL(cfg.OperatorWebhookURL), cfg.OperatorWebhookSecret != "")
		// Wire the DMARC alerter into the same notifier. The inbound
		// server constructed the alerter with a nil notifier earlier;
		// we install the live sender here so threshold breaches dispatch
		// the same webhook as member-state events.
		if deps.bindDMARCAlertNotifier != nil {
			deps.bindDMARCAlertNotifier(dmarcWebhookNotifier{sender: notifier, reviewBaseURL: webhookReviewBase})
		}
	}

	// Staging has no production signing keys and confines operator mail to
	// the loopback catcher. Production still requires its configured signer.
	opSigner, opSender := operatorMailDelivery(cfg.IsStaging(), cfg.OperatorDKIMDomain, operatorKeys, store, relay.StagingOpMailSender("127.0.0.1:1025"))
	if opSender != nil {
		opMailer := relay.NewOpMailer(
			relay.OpMailContext{RelayDomain: cfg.OperatorDKIMDomain},
			opSigner,
			opSender,
			relay.WithOpMailMetrics(metrics),
		)
		// Reply-To for user-facing system mail. SYSTEM_MAIL_REPLY_TO /
		// cfg.SystemMailReplyTo wins; OperatorForwardTo is the fallback
		// so a single forwarder config does double-duty for inbound
		// postmaster mail AND outbound Reply-To. Empty on both omits
		// the header (replies route to the From: domain).
		if replyTo := cfg.SystemMailReplyTo; replyTo != "" {
			opMailer.SetSystemMailReplyTo(replyTo)
		} else if cfg.OperatorForwardTo != "" {
			opMailer.SetSystemMailReplyTo(cfg.OperatorForwardTo)
		}
		opMailer.SetMailTemplates(deps.mailTemplates)
		// Optional Resend HTTP transport for user-facing
		// system mail (signup verification, welcome, key-regen, GDPR
		// deletion notices). Opt-in via MAIL_TRANSPORT=resend AND
		// RESEND_API_KEY in env; either missing falls back to the
		// direct-MX path silently with a log line so the operator can
		// diagnose. Operator-internal mail (operator-ping, FBL complaint)
		// stays on direct-MX regardless — that lives on d=atmos.email.
		if !cfg.IsStaging() && strings.EqualFold(cfg.MailTransport, "resend") {
			resendKey := os.Getenv("RESEND_API_KEY")
			if resendKey == "" {
				log.Printf("opmail.resend.disabled: MAIL_TRANSPORT=resend but RESEND_API_KEY is empty; falling back to direct-MX transport")
			} else {
				fromAddr := cfg.ResendFromAddress
				if fromAddr == "" {
					fromAddr = "Comail <hello@comail.at>"
				}
				resendTx, err := relay.NewResendTransport(resendKey, fromAddr)
				if err != nil {
					log.Printf("opmail.resend.init_error: %v — falling back to direct-MX transport", err)
				} else {
					opMailer.SetTransport(resendTx)
					log.Printf("opmail.resend.enabled: from=%q (user-facing system mail routes via Resend; operator-internal mail stays on direct-MX)", fromAddr)
				}
			}
		}
		// Operator-ping links target the admin mux (/ui/member/*), which
		// is NOT served by the public listener. Use AdminBaseURL — fall
		// back to PublicBaseURL with a startup warning when unset so an
		// unconfigured deploy still produces a (broken) link rather than
		// dropping the operator-ping send entirely.
		reviewBase := cfg.AdminBaseURL
		if reviewBase == "" {
			log.Printf("config.admin_base_url_unset: falling back to PublicBaseURL=%q for operator-ping links — set adminBaseUrl in relay config to fix", cfg.PublicBaseURL)
			reviewBase = cfg.PublicBaseURL
		}
		adminAPI.SetOpMailer(opMailer, cfg.OperatorForwardTo, reviewBase)
		adminAPI.SetOpMailPublicSite(cfg.SiteBaseURL)
		adminAPI.SetOperatorMailRecipients(cfg.OperatorMailRecipients)
		// Optional ntfy push for new-signup operator alerts.
		// Fires alongside the operator-ping email. Disabled when either the
		// topic URL (config) or NTFY_ATMOS_TOKEN (env, from sops) is empty.
	}

	// Optional high-severity test-page channel for the operator dashboard's
	// "Send test page" button (chainlink #1174). Independent of opMailer:
	// it uses the configured alert topic and bearer token. The button is
	// hidden when either the topic URL or token is empty.
	if ntfyToken := os.Getenv("NTFY_ATMOS_TOKEN"); ntfyToken != "" && cfg.AlertNtfyTopicURL != "" {
		adminAPI.SetAlertNtfy(cfg.AlertNtfyTopicURL, ntfyToken)
		log.Printf("ntfy.testpage.enabled: topic=%s", cfg.AlertNtfyTopicURL)
	}

	// Bind the inbound FBL handler's late notifier to the admin API now
	// that adminAPI exists. Inbound was constructed earlier (in main())
	// and held this slot open via the bindFBLNotifier setter.
	deps.bindFBLNotifier(adminAPI.FireFBLComplaint)

	// Owned-domains warming. Seed addresses are stored in the database so
	// operators can view and edit them in the admin UI; the
	// WARMUP_SEED_ADDRESSES env var seeds the table on first startup for a
	// smooth migration from legacy config. Empty env var + empty table
	// disables the feature. One OwnedDomainsWarmer drives BOTH owned-domain
	// warming lanes: the shared-platform batch (operator relay domain, 6h)
	// and the our-domain drip (operator/cooperative-owned DIDs, ~20min).
	var ws *relay.WarmupSender
	// warmer is declared at the outer scope so the warming dashboard can be
	// wired with scheduler timing (SetWarmupSchedulerInfo) + the pause
	// control after warmupUI is built, outside the warmer-construction block
	// below. Nil when warming is disabled — the dashboard then renders the
	// Scheduler timing fields as "—".
	var warmer *relay.OwnedDomainsWarmer

	var envSeedList []string
	if seeds := os.Getenv("WARMUP_SEED_ADDRESSES"); seeds != "" {
		envSeedList = strings.Split(seeds, ",")
		for i := range envSeedList {
			envSeedList[i] = strings.TrimSpace(envSeedList[i])
		}
	}
	if err := store.BootstrapWarmupSeeds(ctx, envSeedList); err != nil {
		log.Printf("warmup.seed_bootstrap_error: %v", err)
	}

	// Enable warmup if there are any configured seeds (env bootstrap or
	// pre-existing DB rows) and operator DKIM keys are available.
	configuredSeeds, err := store.ListWarmupSeeds(ctx)
	if err != nil {
		log.Printf("warmup.list_seeds_error: %v", err)
	}
	if len(configuredSeeds) > 0 && operatorKeys != nil && cfg.OperatorDKIMDomain != "" {
		var fromParts []string
		if fp := os.Getenv("WARMUP_FROM_LOCAL_PARTS"); fp != "" {
			for _, p := range strings.Split(fp, ",") {
				fromParts = append(fromParts, strings.TrimSpace(p))
			}
		}
		safetyPolicyCheck := deps.memberSafetyPolicyCheck
		if safetyPolicyCheck == nil {
			safetyPolicyCheck = authoritativeMemberSafetyPolicyCheck(deps.accounts, deps.ospreyEnforcer)
		}
		ws = relay.NewWarmupSender(relay.WarmupConfig{
			SeedAddresses:      envSeedList,
			FromLocalParts:     fromParts,
			MemberLookup:       deps.memberLookup,
			Queue:              queue,
			OperatorKeys:       operatorKeys,
			OperatorDKIMDomain: cfg.OperatorDKIMDomain,
			RelayDomain:        cfg.Domain,
			OwnedSenderDomains: deps.warmupOwnedSenderDomains,
			VERPSigner:         deps.verpSigner,
			InsertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
				// This callback is wired only for relay-originated mail —
				// per-member warmup sends and dashboard test-sends. Both
				// are tagged is_test=1 (chainlink #910) so they're excluded
				// from every reputation/stats read site. Real member
				// submissions go through cmd/relay/submission.go, which
				// leaves IsTest at its false default.
				return store.InsertMessage(ctx, &relaystore.Message{
					MemberDID: did,
					FromAddr:  from,
					ToAddr:    to,
					MessageID: msgID,
					Status:    relaystore.MsgQueued,
					CreatedAt: time.Now().UTC(),
					IsTest:    true,
				})
			},
			IncrSendCount: func(ctx context.Context, did string) {
				if err := store.IncrementSendCount(ctx, did); err != nil {
					log.Printf("warmup.send_count_increment_error: did=%s error=%v", did, err)
				}
			},
			// Pause gate (chainlink #419). Warmup sends skip silently when the
			// domain is manually paused or the active domain-pause evaluator
			// writes a reputation pause.
			DomainPauseCheck: func(ctx context.Context, domain string) (bool, string, error) {
				_, reason, paused, err := store.GetDomainPauseInfo(ctx, domain)
				return paused, reason, err
			},
			// Send-test gate (chainlink #433). New enrollments default to
			// warmup_eligible=0; operators can flip manually, and recorded
			// receiver evidence auto-flips at the DKIM-pass threshold.
			WarmupEligibilityCheck: func(ctx context.Context, domain string) (bool, error) {
				return store.IsWarmupEligible(ctx, domain)
			},
			DestinationBreaker: deps.warmupBreaker,
			SafetyPolicyCheck:  safetyPolicyCheck,
		})
		ws.SetStore(store)
		adminAPI.SetWarmupSender(ws)
		log.Printf("warmup.enabled: seed_count=%d owned_sender_domains=%v", len(configuredSeeds), deps.warmupOwnedSenderDomains)

		// Shared-platform batch cadence (chainlink #569a): keeps the operator
		// DKIM domain reputation warm by firing one SendOperatorBatch every
		// OPWARMUP_INTERVAL (default 6h) to the active seed addresses. The
		// batch lane bypasses the pause/eligibility gates — those protect
		// owned DID domains, not the relay's own shared platform. Set
		// OPWARMUP_INTERVAL=off to disable (BatchInterval=0 → no batch lane).
		batchInterval := 6 * time.Hour
		if v := os.Getenv("OPWARMUP_INTERVAL"); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				batchInterval = d
			} else if v == "off" || v == "disabled" {
				batchInterval = 0
			} else {
				log.Printf("opwarmup.interval_parse_error: value=%q falling back to 6h: err=%v", v, err)
			}
		}

		// Our-domain drip set: the operator/cooperative-owned DIDs warmed on
		// the ~20min cadence. Reads
		// WARMUP_OWNED_DIDS, falling back to the legacy WARMUP_DIDS alias so
		// no owned domain silently stops warming on upgrade. Empty → no drip
		// lane.
		ownedDIDs := ownedDomainsFromEnv()

		// One warmer owns both lanes. Each lane preserves its exact cadence,
		// DKIM signing, gates, and delivery routing (behavior-preserving);
		// the former "operator warmup" + "member warmup" split is collapsed
		// into the single owned-domains warming model.
		warmer = relay.NewOwnedDomainsWarmer(relay.OwnedDomainsWarmerConfig{
			Sender:         ws,
			OurDomainDIDs:  ownedDIDs,
			BatchInterval:  batchInterval,
			BatchGrace:     30 * time.Second, // startup grace so SMTP listener + queue are up (former operator-warmup grace)
			BatchStatePath: filepath.Join(cfg.StateDir, relay.OwnedDomainsBatchStateFilename),
		})
		warmer.Start(ctx)
		if len(ownedDIDs) > 0 {
			log.Printf("warmup.owned_dids: dids=%v", ownedDIDs)
		}
	} else {
		log.Printf("warmup.disabled: no_seeds=%v no_operator_keys=%v no_operator_domain=%v",
			len(configuredSeeds) == 0, operatorKeys == nil, cfg.OperatorDKIMDomain == "")
	}

	// Durable notification queue worker. Drains pending_notifications
	// rows queued by the Relay mail API and Accounts handoffs, dispatching
	// each via the admin API's kind-aware DeliverNotification. Failures
	// retry with exponential backoff and dead-letter after
	// MaxNotificationAttempts.
	notifyWorker := notify.NewQueueWorker(store, adminAPI.DeliverNotification, 15*time.Second)
	relay.GoSafe("notify.queue", func() {
		if err := notifyWorker.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("notify.queue: %v", err)
		}
	})
	log.Printf("notify.queue.enabled: tick=15s max_attempts=%d", relaystore.MaxNotificationAttempts)

	adminMux := http.NewServeMux()
	adminTokens := []string{cfg.AdminToken, cfg.AdminTokenPrev}
	operatorVerifier := deps.sessionVerifier
	// Sentinel inspection + mutation endpoints. Mounted on the
	// private-only admin mux. PR-C added the CSRF-protected POSTs
	// (override / escalate / ack); the GET-only inspection routes from
	// PR-A still sit alongside them under the same /admin/sentinel/*
	// prefix.
	//
	// The specific routes (alerts, csrf-token, alerts/{id}/ack) are
	// registered BEFORE the prefix catch-all so they dispatch to the
	// dedicated handlers rather than the DID-lookup fallback. Go's
	// http.ServeMux pattern matcher prefers the more specific pattern,
	// but the prefix mount ("/admin/sentinel/") is ambiguous with
	// "/admin/sentinel/alerts" — explicit ordering keeps the intent
	// readable.
	// GET inspection routes are dashboard reads — bearer-gate them like the
	// rest of the HTML operator surface.
	// The mutation routes below keep their double-submit CSRF posture
	// (browser HTMX, cookie-less) and also use the identity-aware dashboard
	// gate so server-side role checks have a signed principal to authorize.
	adminMux.Handle("/admin/sentinel/csrf-token", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, sentinelCSRFTokenHandler()))
	adminMux.Handle("/admin/sentinel/alerts", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, sentinelAlertsAdminHandler(store)))
	// Mutation routes wrap their handlers in the double-submit CSRF
	// middleware. Each registers its own literal pattern so the
	// ServeMux match is unambiguous against the /admin/sentinel/
	// prefix catch-all. The handler does its own path parsing for
	// the {did} / {id} segment since http.ServeMux's path patterns
	// don't help when the variable is in the middle.
	adminMux.Handle("/admin/sentinel/alerts/", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, requireSentinelCSRF(sentinelAlertAckHandler(store))))
	adminMux.Handle("/admin/sentinel/", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, requireSentinelCSRF(sentinelDIDMutationRouter(store, deps.sentinel, sentinelAdminHandler(store, deps.sentinel)))))
	// Bare /admin/sentinel is the GET dashboard read — bearer-gate it (M6).
	adminMux.Handle("/admin/sentinel", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, sentinelAdminHandler(store, deps.sentinel)))
	// Signed operator inspection and bearer override APIs remain local.
	relayFlagSnap := func() []featureflags.Resolution {
		return featureflags.SnapshotResolved(featureflags.BinaryRelay, cfg.Features, featureflags.TargetingConfig(), featureflags.CurrentOverrides())
	}
	overridesPath := filepath.Join(cfg.StateDir, flagOverridesFilename)
	auditPath := filepath.Join(cfg.StateDir, flagOverridesAuditFilename)
	adminMux.Handle("GET /admin/flags", requireDashboardAuthWithIdentity(operatorVerifier, store, deps.sessionIssuer, metrics, relayFlagViewerHandler(relayFlagSnap)))
	adminMux.Handle("POST /admin/flags/override", flagOverrideHandler(overridesPath, auditPath, adminTokens))
	adminMux.Handle("DELETE /admin/flags/override", flagOverrideHandler(overridesPath, auditPath, adminTokens))
	adminMux.Handle("GET /admin/flags/overrides", flagOverridesGetHandler(overridesPath, adminTokens))
	// Member delivery controls use the admin API's bearer authorization.
	adminMux.Handle("POST /admin/members/{did}/warming-override", adminAPI)
	adminMux.Handle("DELETE /admin/members/{did}/warming-override", adminAPI)
	adminMux.Handle("POST /admin/members/{did}/limits", adminAPI)
	adminMux.Handle("DELETE /admin/members/{did}/limits", adminAPI)
	adminMux.Handle("/", adminAPI)
	adminMux.Handle("/metrics", promhttp.HandlerFor(deps.metricsRegistry, promhttp.HandlerOpts{}))
	adminHandler := gzipMiddleware(routePrivateApplications(deps.apps, adminMux))
	adminServer := &http.Server{
		Addr:         cfg.AdminAddr,
		Handler:      adminHandler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	relay.GoSafe("admin.serve", func() {
		log.Printf("admin API listening on %s", cfg.AdminAddr)
		if err := adminServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("admin server: %v", err)
		}
	})

	// Admin loopback listener (chainlink #1082). When configured, serve the
	// SAME admin mux on a loopback address so a reverse proxy can proxy
	// /ui/* to it — this is the private network reachability path for the
	// dashboard. Auth is the operator atproto-session cookie checked by the
	// gate (#1266); the listener no longer confers any identity trust. Cross-
	// host consumers (labeler /admin/sender-reputation, metrics scrape) keep
	// using the private network listener above. Empty AdminLoopbackAddr disables this.
	if cfg.AdminLoopbackAddr != "" {
		loopbackServer := &http.Server{
			Addr:         cfg.AdminLoopbackAddr,
			Handler:      adminHandler,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  120 * time.Second,
		}
		relay.GoSafe("admin.serve.loopback", func() {
			log.Printf("admin identity listener on %s", cfg.AdminLoopbackAddr)
			if err := loopbackServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("admin loopback server: %v", err)
			}
		})
		// Graceful shutdown: the primary adminServer is shut down by the
		// caller (main.go), but this second listener is owned here. Drain it
		// when the root context is cancelled.
		relay.GoSafe("admin.serve.loopback.shutdown", func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = loopbackServer.Shutdown(shutdownCtx)
		})
	}

	return adminServer, adminAPI, adminMux, admincontrol.NewRuntime(admincontrol.RuntimeOptions{
		Store: store, API: adminAPI, Queue: queue, Labels: deps.labelChecker, Warmup: ws, WarmupDomains: ownedSenderDomainsFromEnv(), Warmer: warmer, Sentinel: deps.sentinel,
		Flags: &flagsControl{overridesPath: overridesPath, auditPath: auditPath, snapshot: relayFlagSnap},
	})
}

// authoritativeMemberSafetyPolicyCheck gives relay-originated member sends
// the same live final gate as SMTP and HTTP submission. Relay state is always
// reloaded, even when Osprey is disabled, and is deliberately read after the
// live Osprey request so a concurrent suspension, deletion, domain transfer,
// pause, or account-class downgrade cannot be hidden by stale state.
type memberSafetyPolicyDeps struct {
	labels             *relay.LabelChecker
	domainControlCheck func(context.Context, string, string) error
}

type memberSafetyPolicyError struct {
	temporary bool
	reason    string
	err       error
}

func (e *memberSafetyPolicyError) Error() string {
	if e.err == nil {
		return e.reason
	}
	return e.reason + ": " + e.err.Error()
}

func (e *memberSafetyPolicyError) Unwrap() error { return e.err }

func authoritativeMemberSafetyPolicyCheck(accounts relay.AccountReader, enforcer *relay.OspreyEnforcer, optional ...memberSafetyPolicyDeps) func(context.Context, string, string) error {
	var deps memberSafetyPolicyDeps
	if len(optional) > 0 {
		deps = optional[0]
	}
	return func(ctx context.Context, did, domain string) error {
		var policy *relay.LabelPolicy
		if enforcer != nil {
			var err error
			policy, err = enforcer.GetPolicyAuthoritative(ctx, did)
			if err != nil {
				return &memberSafetyPolicyError{temporary: true, reason: "osprey_policy_unavailable", err: err}
			}
		}
		if accounts == nil {
			return &memberSafetyPolicyError{temporary: true, reason: "account_policy_unavailable"}
		}
		member, err := accounts.GetMemberPolicyContext(ctx, did, domain)
		if err != nil {
			return &memberSafetyPolicyError{temporary: true, reason: "account_policy_unavailable", err: err}
		}
		if member.Status != relaystore.StatusActive || member.DeletionPending {
			return &memberSafetyPolicyError{reason: "account_inactive"}
		}
		if domain != "" && !member.DomainOwned {
			return &memberSafetyPolicyError{reason: "domain_not_owned"}
		}
		if member.DomainPaused {
			return &memberSafetyPolicyError{reason: "domain_paused"}
		}
		if deps.domainControlCheck != nil {
			if err := deps.domainControlCheck(ctx, did, domain); err != nil {
				var gateErr *submissionGateError
				temporary := errors.As(err, &gateErr) && gateErr.class == submissionGateDomainControlUnavailable
				reason := "domain_control_invalid"
				if temporary {
					reason = "domain_control_unavailable"
				}
				return &memberSafetyPolicyError{temporary: temporary, reason: reason, err: err}
			}
		}
		if deps.labels != nil {
			ok, err := deps.labels.CheckLabels(ctx, did, member.SendCount)
			if err != nil {
				return &memberSafetyPolicyError{temporary: true, reason: "label_unavailable", err: err}
			}
			if !ok {
				return &memberSafetyPolicyError{reason: "label_denied", err: relay.ErrRequiredLabelsMissing}
			}
		}
		if enforcer != nil && relay.PolicyBlocksAccount(policy, member.AccountClass) {
			return &memberSafetyPolicyError{reason: "osprey_policy_blocked"}
		}
		return nil
	}
}

// requireDashboardAuth wraps a dashboard handler in the same bearer-token
// gate the JSON admin API uses (admin.API.requireAuth), so the HTML
// operator dashboard is no longer protected by network reachability ALONE
// Defense in depth: the
// private network firewall stays the first control; this is the second, so a
// firewall gap or an accidental 0.0.0.0 bind doesn't hand an unauthenticated
// attacker the full operator UI (suspend/approve/regenerate/delete).
//
// tokens is the same primary+previous admin-token pair the JSON API and
// the flag endpoints accept, compared in constant time by bearerAuthorized.
// An empty token set fails closed (bearerAuthorized returns false for
// every request), matching requireAuth's posture when adminToken is unset.
func requireDashboardAuth(tokens []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bearerAuthorized(r, tokens) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireDashboardAuthWithIdentity wraps a dashboard handler with the operator's
// atproto-OAuth session — the SOLE operator login path (chainlink #1266). A
// request is granted iff it carries a valid operator-session cookie
// (HMAC-signed, unexpired, UA-bound, FlowOperator) for a DID that is CURRENTLY
// an operator (role looked up per-request, so revocation takes effect on the
// next request). Everything else is denied: a browser navigation →
// /operator/login, otherwise 401. Inert (deny-all) when verifier or store is nil.
//
// issuer + metrics drive the access-observability + sliding-refresh additions
// (chainlink #1816) WITHOUT weakening authorization:
//   - When a request passes BOTH Verify AND the operator-role check, and the
//     ticket is past HALF its lifetime, RefreshOperatorSession re-mints a fresh
//     FlowOperator cookie bound to the SAME did+ua. The re-mint runs only AFTER
//     authorization has already succeeded — it never grants a session to a DID
//     that did not pass Verify + OperatorRole.
//   - metrics.OperatorPortalAccess is incremented on each granted / refreshed /
//     denied outcome (nil-safe). did is intentionally NOT a label (PII +
//     cardinality); the structured operator.dashboard.access log line carries
//     did_hash for correlation.
//
// The private network gate stays in front (defense in depth), and the
// /admin/dev/* + flags/newsletter machine APIs keep their own bearer auth —
// this gate governs only the human dashboard surface. The former
// Tailscale-User-Login allowlist and dashboard bearer-token paths were removed
// here: atproto is now the single front door (chainlink #1266).
func requireDashboardAuthWithIdentity(verifier *sessions.Verifier, store *relaystore.Store, issuer *sessions.Issuer, metrics *relay.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Operator atproto-OAuth session — the only grant. On any miss (no
		// cookie, bad signature/expiry/UA, lookup error, or a DID that is no
		// longer an operator) the request is denied.
		if verifier != nil && store != nil {
			c, err := r.Cookie(sessions.OperatorCookieName)
			if err != nil || c == nil {
				denyDashboard(w, r, "no-cookie", metrics, "")
				return
			}
			ticket := strings.TrimSpace(c.Value)
			if ticket == "" {
				denyDashboard(w, r, "empty-cookie", metrics, "")
				return
			}
			v, verr := verifier.Verify(ticket, r.UserAgent(), sessions.FlowOperator)
			if verr != nil {
				// Verify distinguishes ua-mismatch / expired / bad-signature /
				// flow-mismatch via its error text — surface that text so the
				// deny log identifies which arm fired (the "re-auth every
				// tab" diagnostic, chainlink #1816).
				denyDashboard(w, r, "verify-failed", metrics, verr.Error())
				return
			}
			role, rerr := store.OperatorRole(r.Context(), v.DID)
			if rerr != nil {
				denyDashboard(w, r, "role-lookup-error", metrics, rerr.Error())
				return
			}
			if _, ok := operator.ParseRole(role); !ok {
				denyDashboard(w, r, "not-operator", metrics, "")
				return
			}
			// Authorization PASSED — the request is granted. Sliding refresh
			// (chainlink #1816): when the ticket is past half its lifetime,
			// re-mint a fresh FlowOperator cookie so active use never expires.
			// This runs ONLY after Verify + OperatorRole succeeded; it cannot
			// grant a session to a DID that did not already pass both. A zero
			// ExpiresAt (should not happen with the current issuer, but the
			// gate stays fail-safe) means "unknown expiry → don't slide".
			refreshed := false
			if issuer != nil && !v.ExpiresAt.IsZero() && time.Until(v.ExpiresAt) < operatorTicketHalfLife() {
				sessions.RefreshOperatorSession(w, issuer, v.DID, r.UserAgent())
				refreshed = true
				if metrics != nil {
					metrics.OperatorPortalAccess.WithLabelValues("refreshed").Inc()
				}
			}
			if metrics != nil {
				metrics.OperatorPortalAccess.WithLabelValues("granted").Inc()
			}
			// Structured success log the Grafana logs panel can query. did is
			// hashed (loghash.ForLog, 16-hex SHA-256 prefix) so a log file
			// leak cannot deanonymise the operator; "source=atproto" pins the
			// single front door; "refreshed" tracks sliding-refresh health.
			log.Printf("operator.dashboard.access: did_hash=%s source=%s refreshed=%t",
				loghash.ForLog(v.DID), "atproto", refreshed)
			next.ServeHTTP(w, admincontrol.WithOperatorIdentity(r, admincontrol.OperatorIdentity{DID: v.DID, Role: role, Source: admincontrol.IdentitySourceAtproto}))
			return
		}
		// nil verifier/store → deny-all. There's no cookie to read and no DID
		// to hash, so the reason is the inert-config case (logged once at
		// startup; the gate fails closed here).
		denyDashboard(w, r, "no-cookie", metrics, "")
	})
}

// operatorTicketHalfLife is the sliding-refresh threshold (chainlink #1816):
// once less than this long remains on the ticket's exp, the gate re-mints an
// already-authenticated session. Half the operator TTL keeps the math readable
// and bounds the worst-case staleness of a refreshed cookie to half a session.
// Defined as a helper (not a const) because operatorTicketTTL is non-const
// (it derives from a time.Duration expression); a const would force a
// conversion at every call site.
func operatorTicketHalfLife() time.Duration {
	return sessions.OperatorTicketTTL / 2
}

// denyDashboard rejects an unauthenticated admin request. A browser navigation
// (GET + Accept: text/html) is redirected to the operator sign-in page so a
// logged-out operator lands on a sign-in screen rather than a bare 401
// ("logged out → nothing of the dashboard; signed in → the full view",
// chainlink #1252). API / machine callers (anything else — POST, JSON, no
// text/html Accept) still get a 401, so bearer clients are unaffected.
//
// reason is one of: "no-cookie", "empty-cookie", "verify-failed",
// "role-lookup-error", "not-operator". It is logged (with a hashed did when
// known and a hashed User-Agent) to give operators the diagnostic for the
// "re-auth every tab" symptom (chainlink #1816) WITHOUT leaking PII: never the
// raw cookie value, never the raw DID, never the raw UA. errDetail (when
// non-empty) is folded into the verify-failed / role-lookup-error log so the
// specific arm (ua-mismatch / expired / bad-signature / flow-mismatch / store
// error text) is identifiable without exposing the ticket itself.
func denyDashboard(w http.ResponseWriter, r *http.Request, reason string, metrics *relay.Metrics, errDetail string) {
	didHash := "-"
	if metrics != nil {
		metrics.OperatorPortalAccess.WithLabelValues("denied").Inc()
	}
	// One structured deny line per request. did_hash is "-" when no DID was
	// known (no-cookie / empty-cookie / verify-failed-before-DID-was-trusted);
	// ua_hash is a 16-hex SHA-256 prefix of r.UserAgent() so the same browser
	// across denials is correlatable but the raw UA string (which can carry
	// extension versions, OS patchlevel, etc.) never lands in journald.
	log.Printf("operator.dashboard.deny: reason=%s did_hash=%s ua_hash=%s detail=%s",
		reason, didHash, hashUAForLog(r.UserAgent()), sanitizeErrDetail(errDetail))
	if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/operator/login", http.StatusSeeOther)
		return
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// hashUAForLog returns a short, log-safe hex prefix of sha64 of the
// User-Agent string. The raw UA is NOT logged (it carries extension versions,
// OS patchlevel, and other fingerprintable material); the hash lets operators
// correlate denials across the same browser without re-identifying it. Empty
// UA → "-" so the field is legible rather than invisible in the log line.
//
// Uses the same 16-hex prefix width as loghash.ForLog for visual consistency,
// but is intentionally unsalted (the UA value space is large enough that
// brute-force reversal is infeasible, and a per-instance salt would defeat the
// cross-process correlation the deny log exists to enable).
func hashUAForLog(ua string) string {
	if ua == "" {
		return "-"
	}
	h := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(h[:])[:16]
}

// sanitizeErrDetail defangs CR/LF/TAB in an error string before it lands in a
// single-line log field. The verify + role
// errors threaded into denyDashboard are internal Go error text (no user
// input), but defanging is cheap defense-in-depth against a future error that
// wraps attacker-controlled bytes (e.g. a malformed JWT segment surfacing in
// the parse error). Empty input returns "" so the detail= field is elided.
func sanitizeErrDetail(s string) string {
	if s == "" {
		return ""
	}
	if !strings.ContainsAny(s, "\r\n\t") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for _, r := range s {
		switch r {
		case '\r':
			b.WriteString(`\r`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// dmarcWebhookNotifier adapts *notify.Sender to the relay.DMARCNotifier
// interface so the DMARC alerter can dispatch through the same operator
// webhook as member-state events. Notify maps the alerter's severity
// onto a notify.EventKind (warning → KindDMARCWarning, critical →
// KindDMARCFailure) and uses the alerter's pre-formatted message as the
// Reason field. Fire-and-forget — never blocks the inbound SMTP path.
type dmarcWebhookNotifier struct {
	sender        *notify.Sender
	reviewBaseURL string
}

// Notify emits a DMARC alert webhook. Always returns nil because Fire is
// fire-and-forget; the alerter's Notify contract uses the error slot only
// for synchronous failure modes (e.g. an HTTP client that returns 5xx).
// The webhook side surfaces drop / failure counters via the existing
// notify.fire log lines.
//
// AdminURL points at /ui/members (not a specific member) because DMARC
// events are domain-scoped and the relay does not resolve a DID here.
func (d dmarcWebhookNotifier) Notify(_ context.Context, severity relay.DMARCAlertSeverity, domain, msg string) error {
	if d.sender == nil {
		return nil
	}
	kind := notify.KindDMARCWarning
	if severity == relay.DMARCAlertCritical {
		kind = notify.KindDMARCFailure
	}
	adminURL := ""
	if d.reviewBaseURL != "" {
		adminURL = d.reviewBaseURL + "/ui/members"
	}
	d.sender.Fire(notify.Event{
		Kind:         kind,
		MemberDomain: domain,
		Reason:       msg,
		AdminURL:     adminURL,
	})
	return nil
}

func ownedDomainsFromEnv() []string {
	raw := os.Getenv("WARMUP_OWNED_DIDS")
	if raw == "" {
		raw = os.Getenv("WARMUP_DIDS") // legacy alias
	}
	if raw == "" {
		return nil
	}
	var dids []string
	seen := map[string]bool{}
	for _, d := range strings.Split(raw, ",") {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		dids = append(dids, d)
	}
	return dids
}

// ownedSenderDomainsFromEnv is the exact domain-level safety boundary for
// operator warmup. Unlike WARMUP_OWNED_DIDS, it cannot be widened by adding a
// customer domain to an otherwise operator-owned DID. Empty configuration is
// intentionally fail-closed in WarmupSender.
func ownedSenderDomainsFromEnv() []string {
	raw := os.Getenv("WARMUP_OWNED_DOMAINS")
	return relaystore.NormalizeWarmupSenderDomains(strings.Split(raw, ","))
}

func operatorMailDelivery(staging bool, domain string, keys *relay.DKIMKeys, store *relaystore.Store, catcher relay.OpMailSendFunc) (*relay.DKIMSigner, relay.OpMailSendFunc) {
	if staging {
		return nil, catcher
	}
	if keys == nil {
		return nil, nil
	}
	return relay.NewDKIMSigner(keys, domain), relay.DefaultOpMailSender(store)
}

func stagingSignupConsoleAdmission(ctx context.Context, did string) bool {
	return did != ""
}
