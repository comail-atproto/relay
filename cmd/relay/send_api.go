// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"github.com/emersion/go-smtp"
)

type sendRequest struct {
	From     string            `json:"from"`
	To       json.RawMessage   `json:"to"`
	Subject  string            `json:"subject"`
	Text     string            `json:"text"`
	HTML     string            `json:"html"`
	ReplyTo  string            `json:"replyTo,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Category string            `json:"category,omitempty"`
}

type sendResponse struct {
	Accepted []recipientResult `json:"accepted"`
	Rejected []recipientResult `json:"rejected,omitempty"`
}

type recipientResult struct {
	Recipient string `json:"recipient"`
	MessageID int64  `json:"messageId,omitempty"`
	Error     string `json:"error,omitempty"`
}

type sendErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

const maxSendBodySize = 1 << 20 // 1 MiB

// sendAPIDummyHash adds bcrypt work for an unknown DID to reduce timing
// differences from a wrong key on a known account. Refuse startup if random
// input or hashing fails.
var sendAPIDummyHash = func() []byte {
	h, err := computeSendAPIDummyHash(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("relay: computeSendAPIDummyHash at startup: %v", err))
	}
	return h
}()

// computeSendAPIDummyHash hashes random input and reports RNG or bcrypt errors.
// The reader parameter lets tests exercise those failures.
func computeSendAPIDummyHash(randSource io.Reader) ([]byte, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(randSource, b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	h, err := relay.HashAPIKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("hash api key: %w", err)
	}
	return h, nil
}

// HandleSendAPI serves POST /v1/send using a member DID and API key.
func (h *submissionHandler) HandleSendAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		sendAPIError(w, http.StatusMethodNotAllowed, "POST required", "METHOD_NOT_ALLOWED")
		return
	}

	// Staging rejects delivery before authentication or body parsing.
	if h.cfg != nil && h.cfg.IsStaging() {
		http.Error(w, "staging: mail delivery disabled", http.StatusServiceUnavailable)
		return
	}

	// A non-empty query DID takes precedence over X-Atmos-DID; use Bearer auth.
	did := r.URL.Query().Get("did")
	if did == "" {
		did = r.Header.Get("X-Atmos-DID")
	}
	if did == "" {
		sendAPIError(w, http.StatusBadRequest, "did query parameter or X-Atmos-DID header required", "AUTH_REQUIRED")
		return
	}
	if !didpkg.Valid(did) {
		sendAPIError(w, http.StatusBadRequest, "invalid DID format", "INVALID_REQUEST")
		return
	}

	apiKey := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		apiKey = strings.TrimPrefix(auth, "Bearer ")
	}
	if apiKey == "" {
		sendAPIError(w, http.StatusUnauthorized, "Authorization: Bearer <api_key> header required", "AUTH_REQUIRED")
		return
	}

	// Throttle by source IP before lookup or bcrypt. Reuse the authentication
	// failure body, with 429 for exhausted budgets.
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		log.Printf("send_api.auth_throttled: ip=%q", loghash.Member(ip))
		sendAPIError(w, http.StatusTooManyRequests, "authentication failed", "AUTH_FAILED")
		return
	}

	mwd, err := h.Lookup(r.Context(), did)
	if err != nil {
		log.Printf("send_api.lookup_error: did=%s error=%v", did, err)
		var smtpErr *smtp.SMTPError
		if !errors.As(err, &smtpErr) {
			sendAPIError(w, http.StatusServiceUnavailable, "account state temporarily unavailable", "TEMPORARILY_UNAVAILABLE")
			return
		}
		sendAPIError(w, http.StatusInternalServerError, "internal error", "INTERNAL_ERROR")
		return
	}
	if mwd == nil {
		// Do comparable password-verification work even when the DID is unknown.
		relay.VerifyAPIKey(apiKey, sendAPIDummyHash)
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return
	}

	// Match active named keys before legacy per-domain hashes. Enforce the
	// matched key's scope once the From domain is known.
	match, ok := mwd.MatchAPIKey(apiKey)
	if !ok {
		h.authThrottle.RecordFailure(ip)
		sendAPIError(w, http.StatusUnauthorized, "authentication failed", "AUTH_FAILED")
		return
	}
	h.authThrottle.Reset(ip)
	// Update last use synchronously within the request, avoiding work after
	// request/store teardown. Errors do not block sending. Named keys update
	// the key row; legacy matches update the domain row.
	stampCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	if match.KeyID != "" {
		if err := h.store.UpdateAPIKeyLastUsed(stampCtx, match.KeyID); err != nil {
			log.Printf("send_api.api_key_last_used.update_error: did=%s key_id=%s error=%v", did, match.KeyID, err)
		}
	} else if err := h.store.UpdateDomainAPIKeyLastUsed(stampCtx, match.ScopeDomain); err != nil {
		log.Printf("send_api.api_key_last_used.update_error: did=%s domain=%s error=%v", did, match.ScopeDomain, err)
	}
	cancel()

	switch mwd.Status {
	case relaystore.StatusSuspended:
		sendAPIError(w, http.StatusForbidden, "account suspended", "SUSPENDED")
		return
	case relaystore.StatusPending:
		sendAPIError(w, http.StatusForbidden, "account pending approval", "PENDING")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxSendBodySize+1))
	if err != nil {
		sendAPIError(w, http.StatusBadRequest, "failed to read request body", "INVALID_REQUEST")
		return
	}
	if len(body) > maxSendBodySize {
		sendAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit", "INVALID_REQUEST")
		return
	}

	var req sendRequest
	if err := json.Unmarshal(body, &req); err != nil {
		sendAPIError(w, http.StatusBadRequest, "invalid JSON: "+err.Error(), "INVALID_REQUEST")
		return
	}

	if req.From == "" {
		sendAPIError(w, http.StatusBadRequest, "from is required", "INVALID_REQUEST")
		return
	}
	if req.Subject == "" {
		sendAPIError(w, http.StatusBadRequest, "subject is required", "INVALID_REQUEST")
		return
	}
	if req.Text == "" && req.HTML == "" {
		sendAPIError(w, http.StatusBadRequest, "at least one of text or html is required", "INVALID_REQUEST")
		return
	}

	// Reject CR/LF in fields that become headers.
	if containsCRLF(req.From) || containsCRLF(req.Subject) || containsCRLF(req.ReplyTo) || containsCRLF(req.Category) {
		sendAPIError(w, http.StatusBadRequest, "header fields must not contain newlines", "INVALID_REQUEST")
		return
	}
	for k, v := range req.Headers {
		if containsCRLF(k) || containsCRLF(v) {
			sendAPIError(w, http.StatusBadRequest, "custom header names/values must not contain newlines", "INVALID_REQUEST")
			return
		}
	}

	recipients, err := parseSendTo(req.To)
	if err != nil {
		sendAPIError(w, http.StatusBadRequest, err.Error(), "INVALID_REQUEST")
		return
	}
	if len(recipients) == 0 {
		sendAPIError(w, http.StatusBadRequest, "to must contain at least one recipient", "INVALID_REQUEST")
		return
	}
	if len(recipients) > 50 {
		sendAPIError(w, http.StatusBadRequest, "maximum 50 recipients per request", "INVALID_REQUEST")
		return
	}
	for _, rcpt := range recipients {
		if containsCRLF(rcpt) {
			sendAPIError(w, http.StatusBadRequest, "recipient addresses must not contain newlines", "INVALID_REQUEST")
			return
		}
	}

	sender, err := parseSendFrom(req.From)
	if err != nil {
		sendAPIError(w, http.StatusBadRequest, err.Error(), "INVALID_REQUEST")
		return
	}
	senderDomain := strings.ToLower(sender.Address[strings.LastIndexByte(sender.Address, '@')+1:])

	// Find an owned sending domain and its DKIM keys before checking key scope.
	var matched *relay.DomainInfo
	for i := range mwd.Domains {
		if strings.EqualFold(mwd.Domains[i].Domain, senderDomain) {
			matched = &mwd.Domains[i]
			break
		}
	}
	if matched == nil {
		owned := make([]string, len(mwd.Domains))
		for i := range mwd.Domains {
			owned[i] = mwd.Domains[i].Domain
		}
		// Only the authenticated owner sees their registered-domain list.
		sendAPIError(w, http.StatusForbidden,
			fmt.Sprintf("sender domain %s is not registered to this account (registered: %s)", senderDomain, strings.Join(owned, ", ")), "DOMAIN_MISMATCH")
		return
	}
	// A domain-scoped key cannot send from a sibling domain, even when both
	// belong to the account. Empty scope still requires an owned From domain.
	if !match.PermitsDomain(senderDomain) {
		log.Printf("send_api.scope_reject: did=%s key_id=%s scope=%s from_domain=%s", did, match.KeyID, match.ScopeDomain, senderDomain)
		sendAPIError(w, http.StatusForbidden,
			fmt.Sprintf("this API key is scoped to %s and cannot send from %s", match.ScopeDomain, senderDomain), "SCOPE_FORBIDDEN")
		return
	}

	authMember := buildSendAuthMember(mwd, matched)

	// Check is advisory and member/domain-scoped, so one recipient is enough
	// here. AcceptWithOutcomes separately checks and debits the whole
	// deliverable batch; passing this check does not reserve its rate budget.
	if err := h.Check(r.Context(), authMember, sender.Address, recipients[0]); err != nil {
		code := classifySendError(err)
		if code.code == "INTERNAL_ERROR" {
			log.Printf("send_api.check_error: did=%s error=%v", mwd.DID, err)
			sendAPIError(w, code.status, "internal error", code.code)
		} else {
			sendAPIError(w, code.status, err.Error(), code.code)
		}
		return
	}

	msgData, err := buildRFC5322(req, matched.Domain)
	if err != nil {
		sendAPIError(w, http.StatusBadRequest, "failed to build message", "INVALID_REQUEST")
		return
	}

	outcomes, err := h.AcceptWithOutcomes(r.Context(), authMember, sender.Address, recipients, msgData)
	if err != nil {
		code := classifySendError(err)
		if code.code == "INTERNAL_ERROR" {
			log.Printf("send_api.submit_error: did=%s error=%v", mwd.DID, err)
			sendAPIError(w, code.status, "internal error", code.code)
		} else {
			sendAPIError(w, code.status, err.Error(), code.code)
		}
		return
	}

	resp := sendResponse{}
	for _, o := range outcomes {
		if o.Err == nil {
			resp.Accepted = append(resp.Accepted, recipientResult{
				Recipient: o.Recipient,
				MessageID: o.MsgID,
			})
		} else {
			resp.Rejected = append(resp.Rejected, recipientResult{
				Recipient: o.Recipient,
				Error:     o.Err.Error(),
			})
		}
	}

	if len(resp.Accepted) == 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(recipientFailureHTTPStatus(outcomes))
		json.NewEncoder(w).Encode(resp)
		return
	}

	h.metrics.MessagesAccepted.Inc()
	log.Printf("send_api.accepted: did=%s domain=%s recipients=%d accepted=%d rejected=%d",
		mwd.DID, matched.Domain, len(recipients), len(resp.Accepted), len(resp.Rejected))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

func recipientFailureHTTPStatus(outcomes []relay.RecipientOutcome) int {
	if len(outcomes) == 0 {
		return http.StatusInternalServerError
	}
	for _, outcome := range outcomes {
		var smtpErr *smtp.SMTPError
		if !errors.As(outcome.Err, &smtpErr) || smtpErr.Code < 400 || smtpErr.Code >= 500 {
			return http.StatusInternalServerError
		}
	}
	return http.StatusServiceUnavailable
}

func parseSendTo(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("to is required")
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		single = strings.TrimSpace(single)
		if single == "" {
			return nil, fmt.Errorf("to must not be empty")
		}
		return []string{single}, nil
	}

	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("to must be a string or array of strings")
	}
	var result []string
	for _, addr := range list {
		addr = strings.TrimSpace(addr)
		if addr != "" {
			result = append(result, addr)
		}
	}
	return result, nil
}

// Parse the visible From separately from the address used for authorization
// and delivery. Reject controls after MIME decoding as well as in the input.
func parseSendFrom(raw string) (*mail.Address, error) {
	invalidControl := func(r rune) bool { return r < 32 && r != '\t' || r == 127 }
	if strings.ContainsFunc(raw, invalidControl) {
		return nil, errors.New("from must not contain control characters")
	}
	sender, err := mail.ParseAddress(raw)
	if err != nil || strings.LastIndexByte(sender.Address, '@') < 0 {
		return nil, errors.New("from must be a valid email address with an optional display name")
	}
	if strings.ContainsFunc(sender.Name, invalidControl) || strings.ContainsFunc(sender.Address, invalidControl) {
		return nil, errors.New("from must not contain control characters")
	}
	if len("From: ")+len(sender.String()) > 998 {
		return nil, errors.New("from exceeds the email header line limit")
	}
	return sender, nil
}

func buildRFC5322(req sendRequest, memberDomain string) ([]byte, error) {
	var buf strings.Builder

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("generate message-id: %w", err)
	}
	msgID := fmt.Sprintf("<%s@%s>", hex.EncodeToString(idBytes), memberDomain)

	// Use the handler's recipient parser so invalid JSON cannot become an
	// empty To header when this builder is called directly.
	toRecipients, err := parseSendTo(req.To)
	if err != nil {
		return nil, fmt.Errorf("parse to: %w", err)
	}

	sender, err := parseSendFrom(req.From)
	if err != nil {
		return nil, err
	}
	fromHeader := sender.String()
	if sender.Name == "" {
		fromHeader = strings.TrimSuffix(strings.TrimPrefix(fromHeader, "<"), ">")
	}

	writeHeader(&buf, "Message-ID", msgID)
	writeHeader(&buf, "Date", time.Now().UTC().Format(time.RFC1123Z))
	writeHeader(&buf, "From", fromHeader)
	writeHeader(&buf, "To", strings.Join(toRecipients, ", "))
	writeHeader(&buf, "Subject", req.Subject)
	if req.ReplyTo != "" {
		writeHeader(&buf, "Reply-To", req.ReplyTo)
	}
	if req.Category != "" {
		writeHeader(&buf, "X-Atmos-Category", req.Category)
	}
	writeHeader(&buf, "MIME-Version", "1.0")

	// Ignore custom overrides of message identity, MIME, and authentication headers.
	for k, v := range req.Headers {
		kl := strings.ToLower(k)
		switch kl {
		case "from", "to", "subject", "date", "message-id", "mime-version",
			"dkim-signature", "content-type", "content-transfer-encoding",
			"return-path", "received", "authentication-results", "arc-seal",
			"arc-message-signature", "arc-authentication-results":
			continue
		}
		writeHeader(&buf, k, v)
	}

	if req.Text != "" && req.HTML != "" {
		boundary := generateBoundary()
		writeHeader(&buf, "Content-Type",
			fmt.Sprintf(`multipart/alternative; boundary="%s"`, boundary))
		buf.WriteString("\r\n")

		mw := multipart.NewWriter(&buf)
		mw.SetBoundary(boundary)

		textPart, _ := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {"text/plain; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		writeQuotedPrintable(textPart, req.Text)

		htmlPart, _ := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {"text/html; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		writeQuotedPrintable(htmlPart, req.HTML)

		mw.Close()
	} else if req.HTML != "" {
		writeHeader(&buf, "Content-Type", "text/html; charset=utf-8")
		writeHeader(&buf, "Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		writeQuotedPrintable(&buf, req.HTML)
	} else {
		writeHeader(&buf, "Content-Type", "text/plain; charset=utf-8")
		writeHeader(&buf, "Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		writeQuotedPrintable(&buf, req.Text)
	}

	return []byte(buf.String()), nil
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func writeHeader(buf *strings.Builder, name, value string) {
	buf.WriteString(name)
	buf.WriteString(": ")
	buf.WriteString(value)
	buf.WriteString("\r\n")
}

func generateBoundary() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("=_atmos_%s", hex.EncodeToString(b))
}

func writeQuotedPrintable(w io.Writer, s string) {
	// Encode non-ASCII/control bytes and equals signs; qpEncodeLine also wraps
	// long lines. Preserve tabs and printable ASCII.
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		encoded := qpEncodeLine(line)
		fmt.Fprintf(w, "%s\r\n", encoded)
	}
}

func qpEncodeLine(line string) string {
	var buf strings.Builder
	col := 0
	for i := 0; i < len(line); i++ {
		b := line[i]
		var enc string
		if b == '=' || b > 126 || (b < 32 && b != '\t') {
			enc = fmt.Sprintf("=%02X", b)
		} else {
			enc = string(b)
		}
		if col+len(enc) > 75 {
			buf.WriteString("=\r\n")
			col = 0
		}
		buf.WriteString(enc)
		col += len(enc)
	}
	return buf.String()
}

type sendErrorCode struct {
	status int
	code   string
}

func classifySendError(err error) sendErrorCode {
	if errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		return sendErrorCode{http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE"}
	}
	if errors.Is(err, relaystore.ErrInsufficientCredits) {
		return sendErrorCode{http.StatusPaymentRequired, "INSUFFICIENT_CREDITS"}
	}
	var gateErr *submissionGateError
	if errors.As(err, &gateErr) {
		switch gateErr.class {
		case submissionGatePolicyUnavailable:
			return sendErrorCode{http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE"}
		case submissionGateDomainControlUnavailable:
			return sendErrorCode{http.StatusServiceUnavailable, "DOMAIN_CONTROL_UNAVAILABLE"}
		case submissionGateDomainControlInvalid:
			return sendErrorCode{http.StatusForbidden, "DOMAIN_CONTROL_INVALID"}
		case submissionGateAccountInactive, submissionGateDomainPaused:
			return sendErrorCode{http.StatusForbidden, "SUSPENDED"}
		case submissionGateAllRecipientsSuppressed:
			// Return an actionable 422 for a fully suppressed batch.
			return sendErrorCode{http.StatusUnprocessableEntity, "ALL_RECIPIENTS_SUPPRESSED"}
		}
	}
	// Prefer typed rate-limit and SMTP errors so wording changes do not alter the
	// response. The string checks below retain message-based classifications.
	var rle *relay.RateLimitError
	if errors.As(err, &rle) {
		return sendErrorCode{http.StatusTooManyRequests, "RATE_LIMITED"}
	}
	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) && smtpErr.Code == 556 && smtpErr.EnhancedCode == (smtp.EnhancedCode{5, 1, 10}) {
		return sendErrorCode{http.StatusUnprocessableEntity, "INVALID_RECIPIENT_DOMAIN"}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "rate limit") || strings.Contains(msg, "Rate limit"):
		return sendErrorCode{http.StatusTooManyRequests, "RATE_LIMITED"}
	case strings.Contains(msg, "queue full"):
		return sendErrorCode{http.StatusServiceUnavailable, "QUEUE_FULL"}
	case strings.Contains(msg, "label"):
		return sendErrorCode{http.StatusForbidden, "LABEL_DENIED"}
	case strings.Contains(msg, "suspended"):
		return sendErrorCode{http.StatusForbidden, "SUSPENDED"}
	case strings.Contains(msg, "osprey"):
		return sendErrorCode{http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE"}
	case strings.Contains(msg, "DKIM DNS records do not match"):
		// A DKIM DNS mismatch is a sender setup problem; return its detail with 422.
		return sendErrorCode{http.StatusUnprocessableEntity, "DKIM_DNS_MISMATCH"}
	default:
		return sendErrorCode{http.StatusInternalServerError, "INTERNAL_ERROR"}
	}
}

func sendAPIError(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(sendErrorResponse{Error: msg, Code: code})
}
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
