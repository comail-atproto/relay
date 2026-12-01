// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Sentinel senders make one bounded attempt; the dispatcher retries failures
// from persisted sentinel_alerts rows. Production wiring must supply the
// SSRF-protected HTTP client. Generic webhooks emit JSON with a Matrix body;
// ntfy delivery authenticates directly to the configured topic.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// WebhookPayload is the flat JSON body sent on each delivery attempt.
type WebhookPayload struct {
	// Kind is constant ("sentinel_alert") so a single receiver can
	// dispatch multiple webhook sources off the same field.
	Kind string `json:"kind"`
	// AlertID is the sentinel_alerts row id — useful for receivers that
	// want to ack via /admin/sentinel/alerts in the future.
	AlertID int64 `json:"alertId"`
	// Tier is yellow / orange / red.
	Tier string `json:"tier"`
	// MemberDID identifies the affected sender.
	MemberDID string `json:"memberDid"`
	// RuleName names the rule that fired.
	RuleName string `json:"ruleName"`
	// Summary is the rule's human-readable one-liner.
	Summary string `json:"summary,omitempty"`
	// MetricsJSON carries the rule's structured evidence verbatim.
	MetricsJSON string `json:"metricsJson,omitempty"`
	// ActionTaken mirrors sentinel_alerts.action_taken ("logged" today;
	// manual escalations persist their operator-attributed action).
	ActionTaken string `json:"actionTaken,omitempty"`
	// CreatedAt is the alert's wall-clock fire time, RFC3339 UTC.
	CreatedAt string `json:"createdAt"`
	// Attempt is the 1-indexed delivery attempt that produced this POST.
	// Receivers can ignore repeats or render "retry N" badges.
	Attempt int64 `json:"attempt"`
	// Mention is the MXID the alerter wants pinged for red tier; empty
	// on yellow/orange (operators read those via the admin UI).
	Mention string `json:"mention,omitempty"`
	// MatrixBody is a pre-formatted text body the receiver can post
	// verbatim into a Matrix room. Includes the @-mention inline when
	// Mention is set.
	MatrixBody string `json:"matrixBody"`
	// Link is the canonical admin-portal deep link for the affected
	// member: {reviewBaseURL}/ui/member/{escaped-did}. DID colons are
	// percent-encoded (%3A) so push clients and Matrix bridges can open
	// the URL without re-encoding issues. Empty when no reviewBaseURL
	// was configured on the sender.
	Link string `json:"link,omitempty"`
}

// ErrWebhookDisabled is the sentinel returned when a caller hands a
// nil sender to Send. Production wiring guards on the nil sender at
// the dispatcher, so this is mostly defensive.
var ErrWebhookDisabled = errors.New("sentinel: webhook sender not configured")

// WebhookSender posts WebhookPayload events to a configured URL with
// a bounded per-attempt timeout. Safe for concurrent use; constructed
// once at relay startup and shared with the Dispatcher.
type WebhookSender struct {
	url           string
	mention       string
	client        *http.Client
	reviewBaseURL string
}

// NtfySender delivers Sentinel alerts directly to an authenticated ntfy
// topic. It deliberately shares Sentinel's durable dispatcher rather than
// using a fire-and-forget notifier, so transport failures remain visible and
// retryable in sentinel_alerts.
type NtfySender struct {
	url           string
	token         string
	client        *http.Client
	reviewBaseURL string
}

func NewNtfySender(topicURL, token string, client *http.Client, reviewBaseURL string) *NtfySender {
	if topicURL == "" || token == "" {
		return nil
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &NtfySender{
		url: topicURL, token: token, client: client,
		reviewBaseURL: strings.TrimRight(reviewBaseURL, "/"),
	}
}

// NewWebhookSender builds a sender bound to url. Returns nil when url
// is empty so call sites can treat "no URL configured" as "disabled"
// without sprinkling extra bool flags. mention is the MXID the alerter
// will @-ping on red tier; empty means red tier alerts still deliver
// but without an inline mention.
//
// reviewBaseURL is the admin-portal base URL (e.g.
// "https://admin.example.com") used to construct /ui/member/{did} deep
// links in every WebhookPayload. Empty disables link generation (Link
// field omitted from the payload).
//
// client supplies the HTTP transport. Production wiring passes a
// ssrfguard-backed client; tests pass http.DefaultClient against
// httptest.NewServer (which binds to loopback and would otherwise be
// blocked by the production guard).
func NewWebhookSender(url, mention string, client *http.Client, reviewBaseURL string) *WebhookSender {
	if url == "" {
		return nil
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &WebhookSender{
		url:           url,
		mention:       mention,
		client:        client,
		reviewBaseURL: strings.TrimRight(reviewBaseURL, "/"),
	}
}

// AttemptTimeout caps each individual delivery attempt. Deliberately
// short relative to the Sentinel tick budget (45s) so a hung Matrix
// receiver can't starve the per-profile evaluation pass that runs
// after RetryPass in the same tick.
const AttemptTimeout = 5 * time.Second

// Send posts one payload synchronously. Returns nil on a 2xx response;
// non-2xx responses, network errors, and ssrfguard rejections all
// surface as errors so the dispatcher can mark the row pending+attempt
// or failed appropriately.
//
// Each call is bounded by AttemptTimeout regardless of the caller's
// context deadline — the dispatcher's RetryPass shares the tick
// context, and a hung receiver must not consume the entire tick
// budget on a single attempt.
func (w *WebhookSender) Send(ctx context.Context, alert relaystore.SentinelAlert) error {
	if w == nil {
		return ErrWebhookDisabled
	}
	attempt := alert.DeliveryAttempts + 1
	mention := ""
	if alert.AlertTier == TierRed {
		mention = w.mention
	}
	link := ""
	if w.reviewBaseURL != "" && alert.MemberDID != "" {
		link = w.reviewBaseURL + "/ui/member/" + sentinelEscapeDIDForPath(alert.MemberDID)
	}
	payload := WebhookPayload{
		Kind:        "sentinel_alert",
		AlertID:     alert.ID,
		Tier:        alert.AlertTier,
		MemberDID:   alert.MemberDID,
		RuleName:    alert.RuleName,
		Summary:     alert.Summary,
		MetricsJSON: alert.MetricsJSON,
		ActionTaken: alert.ActionTaken,
		CreatedAt:   alert.CreatedAt.UTC().Format(time.RFC3339),
		Attempt:     attempt,
		Mention:     mention,
		MatrixBody:  formatMatrixBody(alert, mention),
		Link:        link,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal sentinel webhook: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, AttemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build sentinel webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "atmos-sentinel/1")

	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("sentinel webhook post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain a bounded amount of the response so the connection
		// can be reused (and so error messages carry a hint).
		snippet := readBounded(resp.Body, 256)
		return fmt.Errorf("sentinel webhook status %d: %s", resp.StatusCode, snippet)
	}
	return nil
}

func (n *NtfySender) Send(ctx context.Context, alert relaystore.SentinelAlert) error {
	if n == nil {
		return ErrWebhookDisabled
	}
	link := ""
	if n.reviewBaseURL != "" && alert.MemberDID != "" {
		link = n.reviewBaseURL + "/ui/member/" + sentinelEscapeDIDForPath(alert.MemberDID)
	}
	body := formatMatrixBody(alert, "")
	if link != "" {
		body += "\n\nReview: " + link
	}
	reqCtx, cancel := context.WithTimeout(ctx, AttemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.url, strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("build sentinel ntfy request: %w", err)
	}
	req.SetBasicAuth("comail-deploy-bot", n.token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "comail-sentinel/1")
	req.Header.Set("Title", fmt.Sprintf("Comail Sentinel · %s · %s", strings.ToUpper(alert.AlertTier), alert.RuleName))
	req.Header.Set("Priority", ntfyPriority(alert.AlertTier))
	req.Header.Set("Tags", "warning,comail,sentinel")
	if link != "" {
		req.Header.Set("Click", link)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("sentinel ntfy post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sentinel ntfy status %d: %s", resp.StatusCode, readBounded(resp.Body, 256))
	}
	return nil
}

func ntfyPriority(tier string) string {
	switch tier {
	case TierRed:
		return "high"
	case TierOrange:
		return "default"
	default:
		return "low"
	}
}

// formatMatrixBody formats an alert for a Matrix receiver. The supplied
// mention is prepended; callers decide which tiers should mention an operator.
func formatMatrixBody(alert relaystore.SentinelAlert, mention string) string {
	tier := strings.ToUpper(alert.AlertTier)
	var b strings.Builder
	if mention != "" {
		b.WriteString(mention)
		b.WriteString(" ")
	}
	fmt.Fprintf(&b, "[Sentinel %s] %s — %s", tier, alert.RuleName, alert.MemberDID)
	if alert.Summary != "" {
		b.WriteString(": ")
		b.WriteString(alert.Summary)
	}
	return b.String()
}

// sentinelEscapeDIDForPath encodes DID colons as %3A so push clients
// and Matrix bridges can open /ui/member/{did} links without re-encoding
// issues. Mirrors the identical helper in internal/admin/opmail.go —
// kept local to avoid a cross-package import cycle.
func sentinelEscapeDIDForPath(did string) string {
	return strings.ReplaceAll(url.PathEscape(did), ":", "%3A")
}

// readBounded reads at most n bytes from r and returns the result as
// a trimmed string. Used to attach a short receiver-error snippet to
// webhook failures without unbounded memory growth from a misbehaving
// bridge.
func readBounded(r io.Reader, n int) string {
	buf, _ := io.ReadAll(io.LimitReader(r, int64(n)))
	return strings.TrimSpace(string(buf))
}
