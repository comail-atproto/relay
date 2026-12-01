// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Resend HTTP transport for comail's own system mail (chainlink #701).
//
// When enabled (MAIL_TRANSPORT=resend AND RESEND_API_KEY set), the
// OpMailer's per-Send method routes to ResendTransport.Send() instead
// of the direct-MX path. ResendTransport posts a structured JSON body
// to https://api.resend.com/emails — Resend builds the MIME envelope,
// DKIM-signs with its own selectors on the configured From-domain
// (comail.at), and delivers from its own warmed pool.
//
// Scope: user-facing system mail (signup verification, welcome,
// key-regen, email-change verification, GDPR deletion notices). Operator-
// internal mail (operator-ping, FBL complaint) stays on the direct-MX
// path with d=atmos.email DKIM — those flows are part of the protocol
// layer the rebrand explicitly leaves untouched (chainlink #443).
//
// Failure modes:
//   - 4xx from Resend: surfaced as error to the caller, NOT retried.
//     4xx typically means a misconfigured domain or invalid input —
//     retrying papers over the real bug.
//   - 5xx from Resend: surfaced as error. The caller (admin handler
//     fire-and-forget paths) logs and continues; no auto-retry layer
//     yet. Future: queue + backoff.
//   - Network timeout: surfaced as error. The 30s opMailDeliveryTimeout
//     bounds the entire call.
//
// Security: bearer token comes from RESEND_API_KEY env (sops-encrypted,
// surfaced through the relay-env file at activation). Never logged.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// ResendAPIBaseURL is the production endpoint. Overridable for tests
// that spin up an httptest.Server.
const ResendAPIBaseURL = "https://api.resend.com"

// resendMaxResponseBytes bounds how much of Resend's response we'll
// parse on a non-2xx so a misbehaving upstream cannot stream us into
// OOM. 64KB is generous for an error envelope; real successful
// responses are smaller still.
const resendMaxResponseBytes = 64 * 1024

// resendHTTPTimeout is the per-call timeout for the Resend POST.
// Tighter than opMailDeliveryTimeout (30s) so a Resend outage doesn't
// hold the goroutine for the full opMailDeliveryTimeout — caller can
// surface failure faster and fall through to the next attempt.
const resendHTTPTimeout = 20 * time.Second

// ResendTransport is the MailTransport implementation backed by
// Resend's HTTP API. Construct via NewResendTransport with a non-empty
// API key. From-address is fixed at construction time so a misrouted
// caller can't smuggle a different identity into Resend.
type ResendTransport struct {
	apiKey  string       // bearer credential; sourced from RESEND_API_KEY env
	from    string       // From header value, e.g. "Comail <hello@comail.at>"
	baseURL string       // production constant unless overridden in tests
	http    *http.Client // per-instance so a chaotic test can substitute a fake transport
}

// NewResendTransport builds a transport bound to a specific From-address
// and bearer credential. Both are required — an empty string for either
// returns an error rather than silently degrading.
//
// from MUST be a domain that has been verified in the Resend dashboard
// (DKIM + SPF records published per Resend's per-domain instructions).
// Sends from an unverified domain return 4xx from Resend.
func NewResendTransport(apiKey, from string) (*ResendTransport, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("resend: api key required")
	}
	if strings.TrimSpace(from) == "" {
		return nil, fmt.Errorf("resend: from address required")
	}
	return &ResendTransport{
		apiKey:  apiKey,
		from:    from,
		baseURL: ResendAPIBaseURL,
		http:    &http.Client{Timeout: resendHTTPTimeout},
	}, nil
}

// withBaseURL is a test-only setter that points the transport at an
// httptest.Server. NOT exported — tests in package relay reach in
// directly; external code MUST go through NewResendTransport which
// always lands on the production URL.
func (t *ResendTransport) withBaseURL(url string) *ResendTransport {
	t.baseURL = url
	return t
}

// resendEmailPayload mirrors the request body POST /emails accepts.
// Fields we don't use yet (attachments, cc/bcc, reply_to, scheduled_at,
// tags) are intentionally omitted — adding them is additive and risk-
// free, omitting them keeps the JSON small and the surface narrow.
type resendEmailPayload struct {
	From    string            `json:"from"`
	To      []string          `json:"to"`
	Subject string            `json:"subject"`
	Text    string            `json:"text,omitempty"`
	HTML    string            `json:"html,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	// ReplyTo maps to Resend's dedicated reply_to field. MUST be a
	// top-level field — putting Reply-To inside Headers does not
	// reach the outbound message because Resend filters well-known
	// reply-routing headers out of the freeform Headers map and only
	// honors the dedicated slot. Reported by Scott 2026-05-19 after
	// a click-Reply on a live verification email bounced because the
	// recipient client saw no Reply-To and used From: (hello@comail.at,
	// which has no apex MX) instead.
	ReplyTo string `json:"reply_to,omitempty"`
}

// resendSuccessResponse is the shape Resend returns on 2xx. We only
// care about the ID for the success log line; everything else is
// ignored to keep the dependency on Resend's wire format minimal.
type resendSuccessResponse struct {
	ID string `json:"id"`
}

// resendErrorResponse is the shape Resend returns on non-2xx. Both
// fields are best-effort — a malformed envelope falls back to the raw
// status code in the surfaced error.
type resendErrorResponse struct {
	StatusCode int    `json:"statusCode"`
	Name       string `json:"name"`
	Message    string `json:"message"`
}

// SystemMailMessage is the high-level shape OpMailer hands to a
// MailTransport. Subject + Text are required; HTML is optional. The
// Headers map carries List-Unsubscribe, X-Atmos-System-Mail, etc. —
// preserved across transports so receivers see the same metadata
// whether the delivery path was direct-MX or Resend.
type SystemMailMessage struct {
	To      string            // single recipient (system mail is 1:1)
	Subject string            // ASCII-safe, template-controlled
	Text    string            // required
	HTML    string            // optional; when set, Resend builds a multipart message
	Headers map[string]string // extra headers to attach
	// ReplyTo populates the dedicated reply_to slot on the Resend
	// payload (and the Reply-To MIME header on the direct-MX path).
	// Empty string omits the header. Empirically, Resend filters
	// Reply-To out of the generic Headers map; we must use this
	// dedicated field.
	ReplyTo string
}

// MailTransport is the abstraction OpMailer dispatches through. Two
// implementations: directMXTransport (the existing path, DKIM-signed
// raw bytes via SMTP) and ResendTransport (this file).
//
// The Send method takes the SystemMailMessage and returns the
// transport-assigned Message-ID. Direct-MX transports mint their own;
// Resend's `id` field is returned verbatim and surfaces in the relay
// log line so support can correlate a member's report back to a Resend
// dashboard entry.
type MailTransport interface {
	Send(ctx context.Context, msg SystemMailMessage) (messageID string, err error)
	// Name returns a short identifier ("relay" or "resend") for log
	// lines and metrics labels.
	Name() string
}

// Name returns "resend" — used in opmail log lines and OpMailMetrics
// labels so an operator can tell at a glance which transport carried
// a given send.
func (t *ResendTransport) Name() string { return "resend" }

// Send dispatches the message via Resend's HTTP API. Returns Resend's
// assigned email ID on success — that ID indexes back into the Resend
// dashboard for follow-up debugging (bounce reasons, click tracking,
// etc.). On any non-2xx the error includes Resend's message field
// verbatim so 'domain not verified' / 'invalid from' surface clearly.
func (t *ResendTransport) Send(ctx context.Context, msg SystemMailMessage) (string, error) {
	if t == nil {
		return "", fmt.Errorf("resend: nil transport")
	}
	if strings.TrimSpace(msg.To) == "" {
		return "", fmt.Errorf("resend: recipient required")
	}
	if strings.TrimSpace(msg.Subject) == "" {
		return "", fmt.Errorf("resend: subject required")
	}
	if strings.TrimSpace(msg.Text) == "" && strings.TrimSpace(msg.HTML) == "" {
		return "", fmt.Errorf("resend: text or html body required")
	}

	payload := resendEmailPayload{
		From:    t.from,
		To:      []string{msg.To},
		Subject: msg.Subject,
		Text:    msg.Text,
		HTML:    msg.HTML,
		Headers: msg.Headers,
		ReplyTo: msg.ReplyTo,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("resend: marshal payload: %w", err)
	}

	url := strings.TrimRight(t.baseURL, "/") + "/emails"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("resend: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+t.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := t.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("resend: http: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, resendMaxResponseBytes))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var success resendSuccessResponse
		if err := json.Unmarshal(respBody, &success); err != nil {
			// 2xx with malformed body is suspicious but the send
			// probably went through. Log loud, return success with
			// empty ID rather than failing the caller.
			log.Printf("resend.send.success_decode_error: status=%d err=%v body=%q",
				resp.StatusCode, err, truncateForLog(respBody, 200))
			return "", nil
		}
		return success.ID, nil
	}

	// Non-2xx — surface Resend's error message so the caller's log line
	// names the actual problem ('Domain not verified', 'Invalid from
	// address', etc.) rather than just a status code.
	var apiErr resendErrorResponse
	_ = json.Unmarshal(respBody, &apiErr)
	if apiErr.Message != "" {
		return "", fmt.Errorf("resend: %d %s: %s", resp.StatusCode, apiErr.Name, apiErr.Message)
	}
	return "", fmt.Errorf("resend: http %d: %s", resp.StatusCode, truncateForLog(respBody, 200))
}

// truncateForLog bounds a byte slice's string form so a chatty error
// body doesn't dominate a log line. Used only on the failure paths;
// success bodies are parsed and discarded.
func truncateForLog(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "…"
}
