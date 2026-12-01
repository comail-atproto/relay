// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Inbound-webhook delivery worker (chainlink #1528 phase 2 of 3).
//
// Drains inbound_webhook_deliveries on a ticker. Each tick: refresh
// metrics gauges, claim every due row, POST the stored payload to the
// member's configured endpoint with HMAC signing, persist the outcome
// (delivered / retry / dead-letter), then purge terminal rows older
// than the retention window (custody minimization).
//
// Mirrors the #1005 UnrevokeWorker structure: construction with a
// Config, interval loop with jitter, batch drain, shutdown on ctx
// cancel. The HTTP client is ssrfguard.NewClient (resolve-and-pin at
// dial time via Dialer.Control — the registration-time SSRF check from
// P1 is not sufficient because of DNS rebinding). Redirects are disabled
// entirely so a public URL that 302s to an internal address cannot
// exfiltrate the relay's position.
//
// The worker starts unconditionally in cmd/relay — an empty queue is a
// no-op.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// InboundWebhookHTTPTimeout caps every outbound POST. Generous relative
// to the outbound webhook dispatcher's 10s because inbound webhook
// receivers (Discourse, custom apps) may do real work on receipt
// (parse RFC 822, look up user, create post). 30s matches the task
// spec.
const InboundWebhookHTTPTimeout = 30 * time.Second

// InboundWebhookMaxResponseBytes caps the response body the worker
// reads. We only need the status code; a small body snippet is kept
// for the error log on non-2xx. Anything past this cap is discarded.
// 1 MiB per the task spec.
const InboundWebhookMaxResponseBytes = 1 << 20

// InboundWebhookPurgeAge is how long terminal (delivered + dead_letter)
// rows are kept before the purge pass deletes them. 7 days gives the
// member enough time to inspect the delivery log without growing the
// table without bound.
const InboundWebhookPurgeAge = 7 * 24 * time.Hour

// inboundWebhookBackoffSchedule is the per-attempt delay before the
// next retry. Index = attempt count after the failing attempt
// (1-indexed: after the first failure attempt is 1, so we read
// schedule[0] = 1m). The schedule sums to ~24h across 8 attempts:
// 1m + 5m + 30m + 2h + 6h + 6h + 6h + 6h.
var inboundWebhookBackoffSchedule = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
	6 * time.Hour,
	6 * time.Hour,
	6 * time.Hour,
	6 * time.Hour,
}

// inboundWebhookBackoff returns the retry delay for the given attempt
// count (post-increment). After the last schedule entry the delay
// stays at the last value — but the dead-letter check is separate
// (MaxInboundWebhookAttempts).
func inboundWebhookBackoff(attempt int) time.Duration {
	if attempt <= 0 {
		return inboundWebhookBackoffSchedule[0]
	}
	idx := attempt - 1
	if idx >= len(inboundWebhookBackoffSchedule) {
		idx = len(inboundWebhookBackoffSchedule) - 1
	}
	return inboundWebhookBackoffSchedule[idx]
}

// CounterInc is the minimal Prometheus surface the worker needs to
// increment delivered / failed / dead-letter counters. Satisfied by
// *prometheus.Counter; tests inject a fake.
type CounterInc interface {
	Inc()
}

// InboundWebhookWorkerConfig collects the dependencies + tuning knobs.
// Required: Store. Accounts defaults to Store. Tick, PerCallTimeout default
// to safe values when zero. HTTPClient is optional (tests inject to bypass the
// SSRF guard for httptest, which binds 127.0.0.1).
type InboundWebhookWorkerConfig struct {
	Store           *relaystore.Store
	Accounts        AccountReader
	RelayDomain     string
	Tick            time.Duration // default 30s
	PerCallTimeout  time.Duration // default 30s (InboundWebhookHTTPTimeout)
	Now             func() time.Time
	HTTPClient      *http.Client // optional; defaults to ssrfguard.NewClient
	AllowPrivateNet bool         // dev/test only — bypass SSRF guard
}

// InboundWebhookWorker drains inbound_webhook_deliveries on a ticker.
// One worker per relay process — same single-writer model as
// UnrevokeWorker.
type InboundWebhookWorker struct {
	store           *relaystore.Store
	accounts        AccountReader
	relayDomain     string
	client          *http.Client
	tick            time.Duration
	perCallTimeout  time.Duration
	now             func() time.Time
	allowPrivateNet bool

	depthGauge        GaugeSetter
	ageGauge          GaugeSetter
	deliveredCounter  CounterInc
	failedCounter     CounterInc
	deadLetterCounter CounterInc
}

// NewInboundWebhookWorker constructs a worker. Defaults fill in for
// any zero fields in the config so the caller in cmd/relay can stay
// terse.
func NewInboundWebhookWorker(cfg InboundWebhookWorkerConfig) *InboundWebhookWorker {
	tick := cfg.Tick
	if tick <= 0 {
		tick = 30 * time.Second
	}
	timeout := cfg.PerCallTimeout
	if timeout <= 0 {
		timeout = InboundWebhookHTTPTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Accounts == nil {
		cfg.Accounts = cfg.Store
	}
	w := &InboundWebhookWorker{
		store:           cfg.Store,
		accounts:        cfg.Accounts,
		relayDomain:     cfg.RelayDomain,
		tick:            tick,
		perCallTimeout:  timeout,
		now:             nowFn,
		allowPrivateNet: cfg.AllowPrivateNet,
	}
	if cfg.HTTPClient != nil {
		w.client = cfg.HTTPClient
	} else if cfg.AllowPrivateNet {
		w.client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		c := ssrfguard.NewClient(timeout)
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
		w.client = c
	}
	return w
}

// SetMetrics wires the depth + oldest-age gauges and the delivered /
// failed / dead-letter counters. Optional — callers without Prometheus
// wired (tests, embedded usage) can skip this.
func (w *InboundWebhookWorker) SetMetrics(depth, age GaugeSetter, delivered, failed, deadLetter CounterInc) {
	w.depthGauge = depth
	w.ageGauge = age
	w.deliveredCounter = delivered
	w.failedCounter = failed
	w.deadLetterCounter = deadLetter
}

// Run drives the worker until ctx is canceled. Each tick: refresh
// metrics, drain due rows, purge old terminal rows.
func (w *InboundWebhookWorker) Run(ctx context.Context) {
	t := time.NewTicker(w.tick)
	defer t.Stop()
	w.refreshMetrics(ctx)
	w.drainOnce(ctx)
	w.purgeOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.refreshMetrics(ctx)
			w.drainOnce(ctx)
			w.purgeOnce(ctx)
		}
	}
}

// drainOnce processes every due row exactly once. Returns
// (processed, errs) for tests + log-line bookkeeping.
func (w *InboundWebhookWorker) drainOnce(ctx context.Context) (processed, errs int) {
	w.queueApplicationBounces(ctx)
	rows, err := w.store.DueInboundWebhookDeliveries(ctx, w.now(), 50)
	if err != nil {
		log.Printf("inbound_webhook_worker.list_error: %v", err)
		return 0, 0
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return processed, errs
		}
		processed++
		if err := w.handleOne(ctx, row); err != nil {
			errs++
		}
	}
	return processed, errs
}

func (w *InboundWebhookWorker) queueApplicationBounces(ctx context.Context) {
	reports, err := w.store.PendingApplicationBounces(ctx, 50)
	if err != nil {
		log.Printf("application_bounce.list_error: %v", err)
		return
	}
	for _, report := range reports {
		allowed, err := w.applicationBounceAllowed(ctx, report)
		if err != nil {
			log.Printf("application_bounce.route_error: message=%d error=%v", report.MessageRowID, err)
			continue
		}
		if !allowed {
			if err := w.store.DiscardApplicationBounce(ctx, report.MessageRowID); err != nil {
				log.Printf("application_bounce.discard_error: message=%d error=%v", report.MessageRowID, err)
			}
			continue
		}
		payload, err := BuildApplicationBounce(report, w.relayDomain)
		if err != nil {
			log.Printf("application_bounce.invalid_report: message=%d error=%v", report.MessageRowID, err)
			if err := w.store.DiscardApplicationBounce(ctx, report.MessageRowID); err != nil {
				log.Printf("application_bounce.discard_error: message=%d error=%v", report.MessageRowID, err)
			}
			continue
		}
		err = w.store.EnqueueApplicationBounce(ctx, report, payload)
		if err != nil {
			log.Printf("application_bounce.enqueue_error: message=%d error=%v", report.MessageRowID, err)
		}
	}
}

func (w *InboundWebhookWorker) applicationBounceAllowed(ctx context.Context, report relaystore.ApplicationBounceReport) (bool, error) {
	if report.Suppressed || !featureflags.OnFor(ctx, featureflags.ApplicationBounces, report.MemberDID) {
		return false, nil
	}
	local, domain, ok := strings.Cut(report.ReturnPath, "@")
	if !ok {
		return false, nil
	}
	// A new exact route or email alias must not redirect feedback accepted
	// for a different application, including between HTTP retry attempts.
	_, aliasFound, err := w.accounts.ResolveAlias(ctx, local, domain)
	if err != nil || aliasFound {
		return false, err
	}
	route, found, err := w.accounts.ResolveInboundRoute(ctx, local, domain)
	if err != nil {
		return false, err
	}
	if !found || route.ID != report.RouteID || route.OwnerDID != report.MemberDID || route.WebhookEndpointID != report.EndpointID {
		return false, nil
	}
	endpoint, err := w.store.GetInboundWebhookEndpoint(ctx, route.WebhookEndpointID, report.MemberDID)
	return err == nil && endpoint.DisabledAt.IsZero(), err
}

func (w *InboundWebhookWorker) applicationBounceRejection(ctx context.Context, report relaystore.ApplicationBounceReport) (string, error) {
	allowed, err := w.applicationBounceAllowed(ctx, report)
	if err != nil || allowed {
		return "", err
	}
	if report.Suppressed {
		return "suppressed", nil
	}
	if !featureflags.OnFor(ctx, featureflags.ApplicationBounces, report.MemberDID) {
		return "flag_off", nil
	}
	return "route_changed", nil
}

func (w *InboundWebhookWorker) deadLetterApplicationBounce(ctx context.Context, row *relaystore.InboundWebhookDelivery, reason string) error {
	if err := w.store.MarkInboundWebhookDeadLetter(ctx, row.ID); err != nil {
		log.Printf("inbound_webhook_worker.deadletter_error: delivery=%d update=%v", row.ID, err)
		return err
	}
	if w.deadLetterCounter != nil {
		w.deadLetterCounter.Inc()
	}
	log.Printf("inbound_webhook_worker.application_bounce_dead_letter: delivery=%d endpoint=%d reason=%s", row.ID, row.EndpointID, reason)
	return nil
}

// purgeOnce deletes terminal (delivered + dead_letter) rows older than
// the retention window. Runs each cycle for custody minimization —
// terminal rows have no operational value past the window.
func (w *InboundWebhookWorker) purgeOnce(ctx context.Context) {
	cutoff := w.now().Add(-InboundWebhookPurgeAge)
	n, err := w.store.PurgeInboundWebhookTerminalDeliveries(ctx, cutoff)
	if err != nil {
		log.Printf("inbound_webhook_worker.purge_error: %v", err)
		return
	}
	if n > 0 {
		log.Printf("inbound_webhook_worker.purged: rows=%d older_than=%s", n, InboundWebhookPurgeAge)
	}
}

// handleOne POSTs the stored payload to the endpoint and persists the
// outcome. Success → MarkInboundWebhookDelivered; failure →
// RescheduleInboundWebhookDelivery or MarkInboundWebhookDeadLetter.
func (w *InboundWebhookWorker) handleOne(ctx context.Context, row *relaystore.InboundWebhookDelivery) error {
	if report, err := w.store.ApplicationBounceForDelivery(ctx, row.ID); err != nil {
		return err
	} else if row.ApplicationBounce && report == nil {
		// Retention or account erasure removed the authorization context.
		// Application feedback must never fall through to ordinary delivery.
		return w.deadLetterApplicationBounce(ctx, row, "purged")
	} else if report != nil {
		if row.EndpointID != report.EndpointID {
			return w.deadLetterApplicationBounce(ctx, row, "endpoint_mismatch")
		}
		reason, err := w.applicationBounceRejection(ctx, *report)
		if err != nil {
			return err
		}
		if reason != "" {
			return w.deadLetterApplicationBounce(ctx, row, reason)
		}
	}
	endpoint, err := w.store.GetInboundWebhookEndpoint(ctx, row.EndpointID, "")
	if err != nil {
		// Endpoint gone or disabled. Dead-letter immediately — no
		// point spending retry budget on a row whose target no longer
		// exists (mirrors the outbound dispatcher's disabled-endpoint
		// path).
		log.Printf("inbound_webhook_worker.endpoint_missing: delivery=%d endpoint=%d error=%v",
			row.ID, row.EndpointID, err)
		if dErr := w.store.MarkInboundWebhookDeadLetter(ctx, row.ID); dErr != nil {
			log.Printf("inbound_webhook_worker.deadletter_error: delivery=%d update=%v", row.ID, dErr)
		}
		if w.deadLetterCounter != nil {
			w.deadLetterCounter.Inc()
		}
		return err
	}

	status, body, postErr := w.post(ctx, endpoint, row)
	success := postErr == nil && status >= 200 && status < 300

	if success {
		if err := w.store.MarkInboundWebhookDelivered(ctx, row.ID); err != nil {
			log.Printf("inbound_webhook_worker.mark_delivered_error: delivery=%d error=%v", row.ID, err)
			return err
		}
		if w.deliveredCounter != nil {
			w.deliveredCounter.Inc()
		}
		log.Printf("inbound_webhook_worker.delivered: delivery=%d endpoint=%d status=%d",
			row.ID, row.EndpointID, status)
		return nil
	}

	// Failure path.
	if w.failedCounter != nil {
		w.failedCounter.Inc()
	}
	attempt := row.Attempts + 1
	errMsg := ""
	if postErr != nil {
		errMsg = postErr.Error()
	} else {
		errMsg = fmt.Sprintf("HTTP %d: %s", status, truncateWebhookBody(body, 200))
	}
	if attempt >= relaystore.MaxInboundWebhookAttempts {
		if dErr := w.store.MarkInboundWebhookDeadLetter(ctx, row.ID); dErr != nil {
			log.Printf("inbound_webhook_worker.deadletter_error: delivery=%d update=%v", row.ID, dErr)
			return dErr
		}
		if w.deadLetterCounter != nil {
			w.deadLetterCounter.Inc()
		}
		log.Printf("inbound_webhook_worker.dead_letter: delivery=%d endpoint=%d url=%s attempts=%d last_error=%v",
			row.ID, row.EndpointID, loghash.RedactURL(endpoint.URL), attempt, errMsg)
		return fmt.Errorf("dead_letter: %s", errMsg)
	}
	nextAttempt := w.now().Add(inboundWebhookBackoff(attempt))
	if err := w.store.RescheduleInboundWebhookDelivery(ctx, row.ID, nextAttempt); err != nil {
		log.Printf("inbound_webhook_worker.reschedule_error: delivery=%d error=%v", row.ID, err)
		return err
	}
	log.Printf("inbound_webhook_worker.retry_scheduled: delivery=%d endpoint=%d url=%s attempts=%d next_in=%s last_error=%v",
		row.ID, row.EndpointID, loghash.RedactURL(endpoint.URL), attempt, inboundWebhookBackoff(attempt), errMsg)
	return fmt.Errorf("retry: %s", errMsg)
}

// post executes the HTTP call. Returns (statusCode, bodySnippet, err)
// where err is non-nil only for transport-level failures (DNS, TLS,
// connection reset, SSRF rejection). A non-2xx response returns the
// status code with nil err — the caller treats >=400 as a retry.
func (w *InboundWebhookWorker) post(ctx context.Context, endpoint *relaystore.InboundWebhookEndpoint, delivery *relaystore.InboundWebhookDelivery) (int, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, w.perCallTimeout)
	defer cancel()

	body, contentType, err := buildInboundWebhookBody(endpoint, delivery)
	if err != nil {
		return 0, "", fmt.Errorf("build body: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint.URL, bytes.NewReader(body))
	if err != nil {
		return 0, "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "comail-inbound-webhook/1")

	ts := w.now().Unix()
	sig := signInboundWebhook([]byte(endpoint.HMACSecret), ts, body)
	req.Header.Set("X-Comail-Signature", sig)
	req.Header.Set("X-Comail-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Comail-Envelope-From", delivery.EnvelopeFrom)
	req.Header.Set("X-Comail-Envelope-To", delivery.EnvelopeTo)
	req.Header.Set("X-Comail-Alias", strconv.FormatInt(delivery.AliasID, 10))
	req.Header.Set("X-Comail-Auth-Results", delivery.AuthResults)

	for k, v := range endpoint.StaticHeaders {
		req.Header.Set(k, v)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, InboundWebhookMaxResponseBytes))
	if resp.StatusCode >= 400 {
		return resp.StatusCode, string(respBody), nil
	}
	return resp.StatusCode, "", nil
}

// buildInboundWebhookBody returns the request body + Content-Type for
// the given endpoint's payload mode.
//
// 'raw' → body = stored payload, Content-Type: message/rfc822
// 'form' → body = application/x-www-form-urlencoded with email=<raw payload>
//
//	(the Discourse handle_mail shape).
func buildInboundWebhookBody(endpoint *relaystore.InboundWebhookEndpoint, delivery *relaystore.InboundWebhookDelivery) ([]byte, string, error) {
	switch endpoint.PayloadMode {
	case relaystore.InboundPayloadModeForm:
		form := url.Values{}
		form.Set("email", string(delivery.Payload))
		return []byte(form.Encode()), "application/x-www-form-urlencoded", nil
	default:
		return delivery.Payload, "message/rfc822", nil
	}
}

// signInboundWebhook returns the hex-encoded HMAC-SHA256 of
// (timestamp + "." + body) keyed by the endpoint secret. The timestamp
// is the decimal Unix seconds. Mirrors the outbound #766 HMAC
// computation (hmac-sha256 over "<ts>.<body>") but uses a plain hex
// format in X-Comail-Signature rather than the Stripe-style
// t=<ts>,v1=<hex> — the Comail-headers convention is defined per the
// P2 task spec.
func signInboundWebhook(secret []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%d.", timestamp)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// refreshMetrics samples queue depth + oldest-age and writes them to
// the configured gauges. No-op when SetMetrics was never called.
func (w *InboundWebhookWorker) refreshMetrics(ctx context.Context) {
	if w.depthGauge == nil && w.ageGauge == nil {
		return
	}
	count, oldestAge, err := w.store.CountInboundWebhookDeliveries(ctx)
	if err != nil {
		log.Printf("inbound_webhook_worker.metrics_error: %v", err)
		return
	}
	if w.depthGauge != nil {
		w.depthGauge.Set(float64(count))
	}
	if w.ageGauge != nil {
		w.ageGauge.Set(float64(oldestAge))
	}
}

func truncateWebhookBody(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
