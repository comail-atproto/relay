// SPDX-License-Identifier: AGPL-3.0-or-later

// Package webhooks dispatches member events through a persistent retry queue.
// Each matching endpoint gets a delivery, deduplicated by endpoint and source
// idempotency key. Production requests use the SSRF guard. Delivery signatures
// use X-Atmos-Signature: t=<unix>,v1=<hex>, as in operator notifications.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// DefaultHTTPTimeout bounds each POST so a slow receiver cannot stall the worker indefinitely.
const DefaultHTTPTimeout = 10 * time.Second

// MaxResponseBytes bounds response reads; failure bodies supply diagnostic snippets.
const MaxResponseBytes = 1 << 14 // 16 KiB

// MaxEndpointURLBytes bounds stored URLs and the URL bytes logged on failures.
const MaxEndpointURLBytes = 2048

const pollInterval = 2 * time.Second

const claimBatchSize = 50

// backoffSchedule indexes retry delays by failed attempt count minus one.
// Delays clamp to the last value; MaxWebhookAttempts separately ends retries.
var backoffSchedule = []time.Duration{
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	1 * time.Hour,
	6 * time.Hour,
	24 * time.Hour,
	24 * time.Hour,
}

// Store provides the dispatcher's queue and endpoint operations.
type Store interface {
	ClaimPendingWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]*relaystore.WebhookDelivery, error)
	GetWebhookEndpoint(ctx context.Context, id int64, did string) (*relaystore.WebhookEndpoint, error)
	MarkWebhookDeliverySucceeded(ctx context.Context, deliveryID string, endpointID int64, statusCode int) error
	MarkWebhookDeliveryRetry(ctx context.Context, deliveryID string, endpointID int64, statusCode int, errMsg string, nextAttempt time.Time, dead bool) error
}

// Dispatcher processes due deliveries serially. Pending reads do not reserve
// rows, so multiple concurrent dispatchers can send the same delivery.
type Dispatcher struct {
	store           Store
	client          *http.Client
	allowPrivateNet bool // dev/test only; permits HTTP URL validation
	now             func() time.Time
	logger          *log.Logger
}

// Option customizes a Dispatcher at construction time.
type Option func(*Dispatcher)

// WithHTTPClient replaces the default SSRF-protected client. Tests use it for
// local receivers; callers must preserve the production dial restrictions.
func WithHTTPClient(c *http.Client) Option {
	return func(d *Dispatcher) { d.client = c }
}

// WithAllowPrivateNet permits HTTP URL validation for tests and local development.
// It does not replace the default client's address checks; local receivers also
// need an appropriate HTTP client. Never enable it in production.
func WithAllowPrivateNet() Option {
	return func(d *Dispatcher) { d.allowPrivateNet = true }
}

// WithClock replaces the default UTC clock.
func WithClock(now func() time.Time) Option {
	return func(d *Dispatcher) { d.now = now }
}

// WithLogger replaces the dispatcher's logger.
func WithLogger(l *log.Logger) Option {
	return func(d *Dispatcher) { d.logger = l }
}

// New uses an SSRF-protected HTTP client unless an option replaces it.
// Run starts polling; RunOnce processes one batch.
func New(store Store, opts ...Option) *Dispatcher {
	d := &Dispatcher{
		store:  store,
		client: ssrfguard.NewClient(DefaultHTTPTimeout),
		now:    func() time.Time { return time.Now().UTC() },
		logger: log.Default(),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Run polls until cancellation, processing each batch serially. Queue errors
// are logged and retried on the next poll.
func (d *Dispatcher) Run(ctx context.Context) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	d.logger.Printf("webhooks.dispatcher.start: poll=%s timeout=%s", pollInterval, DefaultHTTPTimeout)
	for {
		select {
		case <-ctx.Done():
			d.logger.Printf("webhooks.dispatcher.stop: reason=%v", ctx.Err())
			return
		case <-t.C:
			d.tick(ctx)
		}
	}
}

// tick reads one due batch and processes it until complete or cancelled.
func (d *Dispatcher) tick(ctx context.Context) {
	rows, err := d.store.ClaimPendingWebhookDeliveries(ctx, d.now(), claimBatchSize)
	if err != nil {
		d.logger.Printf("webhooks.dispatcher.claim_error: error=%v", err)
		return
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		d.deliver(ctx, row)
	}
}

// RunOnce processes one due batch without waiting for the polling timer.
func (d *Dispatcher) RunOnce(ctx context.Context) {
	d.tick(ctx)
}

func (d *Dispatcher) deliver(ctx context.Context, row *relaystore.WebhookDelivery) {
	endpoint, err := d.store.GetWebhookEndpoint(ctx, row.EndpointID, "")
	if err != nil {
		// Treat lookup errors as terminal rather than scheduling another lookup.
		d.logger.Printf("webhooks.dispatcher.endpoint_missing: delivery=%s endpoint=%d error=%v",
			row.ID, row.EndpointID, err)
		_ = d.store.MarkWebhookDeliveryRetry(ctx, row.ID, row.EndpointID, 0,
			"endpoint deleted", d.now(), true /* dead */)
		return
	}
	if endpoint.Active != relaystore.WebhookEndpointActive {
		// A disabled endpoint dead-letters immediately. Re-enabling it does
		// not retry this row; the member must explicitly replay it.
		_ = d.store.MarkWebhookDeliveryRetry(ctx, row.ID, row.EndpointID, 0,
			"endpoint disabled", d.now(), true /* dead */)
		d.logger.Printf("webhooks.dispatcher.dead_disabled: delivery=%s endpoint=%d",
			row.ID, row.EndpointID)
		return
	}

	status, body, postErr := d.post(ctx, endpoint, row)
	success := postErr == nil && status >= 200 && status < 300

	if success {
		if err := d.store.MarkWebhookDeliverySucceeded(ctx, row.ID, row.EndpointID, status); err != nil {
			d.logger.Printf("webhooks.dispatcher.mark_success_error: delivery=%s error=%v", row.ID, err)
		}
		d.logger.Printf("webhooks.dispatcher.delivered: delivery=%s endpoint=%d status=%d event=%s",
			row.ID, row.EndpointID, status, row.EventType)
		return
	}

	errMsg := ""
	if postErr != nil {
		errMsg = postErr.Error()
	} else {
		errMsg = fmt.Sprintf("HTTP %d: %s", status, truncate(body, 200))
	}
	attempt := row.AttemptCount + 1
	dead := attempt >= relaystore.MaxWebhookAttempts
	nextAttempt := d.now().Add(backoffFor(attempt))
	if err := d.store.MarkWebhookDeliveryRetry(ctx, row.ID, row.EndpointID, status, errMsg, nextAttempt, dead); err != nil {
		d.logger.Printf("webhooks.dispatcher.mark_retry_error: delivery=%s error=%v", row.ID, err)
	}
	d.logger.Printf("webhooks.dispatcher.failed: delivery=%s endpoint=%d status=%d attempt=%d dead=%v error=%q",
		row.ID, row.EndpointID, status, attempt, dead, errMsg)
}

// post validates the URL, signs the unchanged payload, and bounds the request
// and response read. HTTP statuses are returned without a transport error;
// deliver treats only 2xx responses without errors as success.
func (d *Dispatcher) post(ctx context.Context, endpoint *relaystore.WebhookEndpoint, delivery *relaystore.WebhookDelivery) (int, string, error) {
	if err := ValidateEndpointURL(endpoint.URL, d.allowPrivateNet); err != nil {
		return 0, "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint.URL, bytes.NewReader(delivery.Payload))
	if err != nil {
		return 0, "", fmt.Errorf("build request: %w", err)
	}
	ts := d.now().Unix()
	sig := Sign([]byte(endpoint.Secret), ts, delivery.Payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "comail-webhook/1")
	req.Header.Set("X-Atmos-Signature", sig)
	req.Header.Set("X-Atmos-Event", delivery.EventType)
	req.Header.Set("X-Atmos-Delivery", delivery.ID)
	req.Header.Set("X-Atmos-Attempt", fmt.Sprintf("%d", delivery.AttemptCount+1))

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if resp.StatusCode >= 400 {
		return resp.StatusCode, string(body), nil
	}
	return resp.StatusCode, "", nil
}

func backoffFor(attempt int) time.Duration {
	if attempt <= 0 {
		return backoffSchedule[0]
	}
	idx := attempt - 1
	if idx >= len(backoffSchedule) {
		idx = len(backoffSchedule) - 1
	}
	return backoffSchedule[idx]
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// Sign returns X-Atmos-Signature as t=<unix>,v1=<hex>, using HMAC-SHA256
// over "<timestamp>.<body>".
func Sign(secret []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%d.", timestamp)
	mac.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", timestamp, hex.EncodeToString(mac.Sum(nil)))
}

// Verify checks an X-Atmos-Signature against the body and secret.
// tolerance bounds timestamps in either direction to limit replay.
// Signature comparison uses hmac.Equal.
func Verify(secret []byte, signatureHeader string, body []byte, now time.Time, tolerance time.Duration) error {
	if signatureHeader == "" {
		return errors.New("missing signature")
	}
	var ts int64
	var tsSeen bool
	var got string
	for _, part := range strings.Split(signatureHeader, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			// ParseInt rejects trailing garbage in a timestamp.
			parsed, err := strconv.ParseInt(kv[1], 10, 64)
			if err != nil {
				return fmt.Errorf("invalid timestamp: %w", err)
			}
			ts = parsed
			tsSeen = true
		case "v1":
			got = kv[1]
		}
	}
	// Track presence separately because the Unix epoch (t=0) is valid.
	if !tsSeen || got == "" {
		return errors.New("malformed signature")
	}
	delta := now.Sub(time.Unix(ts, 0))
	if delta < -tolerance || delta > tolerance {
		return fmt.Errorf("signature timestamp out of tolerance (delta=%s)", delta)
	}
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(got), []byte(want)) {
		return errors.New("signature mismatch")
	}
	return nil
}

// ValidateEndpointURL rejects oversized URLs, unsupported schemes, missing
// hosts and URL credentials. HTTP is allowed only when allowPrivate is true.
// Credentials in URLs could leak into logs; receivers can verify the
// X-Atmos-Signature HMAC instead.
//
// This validates URL syntax and policy, without DNS resolution or IP checks.
// The production HTTP client's post-DNS, pre-dial SSRF guard enforces the
// network boundary. Endpoint creation and dispatch use this same validator.
func ValidateEndpointURL(raw string, allowPrivate bool) error {
	if len(raw) > MaxEndpointURLBytes {
		return fmt.Errorf("url too long: %d bytes (max %d)", len(raw), MaxEndpointURLBytes)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowPrivate {
			return errors.New("http:// not allowed; use https://")
		}
	default:
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if u.User != nil {
		return errors.New("userinfo (user:pass@) not allowed in webhook URL; use a custom header instead")
	}
	return nil
}
