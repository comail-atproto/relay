// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"

	"github.com/emersion/go-smtp"
)

// lxmSendMessage is the procedure NSID required in the service-auth JWT.
const lxmSendMessage = "email.atmos.sendMessage"

type xrpcErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func xrpcError(w http.ResponseWriter, status int, name, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(xrpcErrorResponse{Error: name, Message: message})
}

// xrpcAuthErrorName identifies token failures without requiring message parsing.
// These verification failures use HTTP 401.
func xrpcAuthErrorName(err error) string {
	switch {
	case serviceauth.IsErrBadAlg(err):
		return "BadJwtAlg"
	case serviceauth.IsErrExpired(err):
		return "ExpiredToken"
	case serviceauth.IsErrWrongAud(err):
		return "WrongAudience"
	case serviceauth.IsErrWrongLxm(err):
		return "WrongLxm"
	case serviceauth.IsErrReplayedJTI(err):
		return "ReplayedToken"
	case serviceauth.IsErrUnresolvableDID(err):
		return "UnresolvableIssuer"
	case serviceauth.IsErrBadSignature(err):
		return "BadSignature"
	default:
		return "AuthFailed"
	}
}

// HandleXRPCSendMessage requires a service-auth JWT with this relay as audience
// and email.atmos.sendMessage as lxm. Its verified issuer and From domain must
// have an active app grant. Sending uses the granting member's limits.
func (h *submissionHandler) HandleXRPCSendMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		xrpcError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "POST required")
		return
	}

	// Staging rejects delivery before authentication or body parsing.
	if h.cfg != nil && h.cfg.IsStaging() {
		xrpcError(w, http.StatusServiceUnavailable, "MailDisabled", "staging: mail delivery disabled")
		return
	}

	// Keep the registered endpoint's 501 response when service auth is unconfigured.
	if h.serviceAuth == nil {
		xrpcError(w, http.StatusNotImplemented, "NotConfigured",
			"service-auth send is not enabled on this relay (no serviceDID configured)")
		return
	}

	token := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	}
	if token == "" {
		xrpcError(w, http.StatusUnauthorized, "AuthRequired",
			"Authorization: Bearer <service-auth JWT> header required")
		return
	}

	// Throttle before JWT verification. Exhausted budgets get 429 with the
	// generic authentication-failure body.
	ip := clientIP(r)
	if !h.authThrottle.Allowed(ip) {
		log.Printf("xrpc_send.auth_throttled: ip=%q", loghash.Member(ip))
		xrpcError(w, http.StatusTooManyRequests, "AuthFailed", "authentication failed")
		return
	}

	claims, err := h.serviceAuth.Verify(r.Context(), token, lxmSendMessage)
	if err != nil {
		h.authThrottle.RecordFailure(ip)
		xrpcError(w, http.StatusUnauthorized, xrpcAuthErrorName(err), err.Error())
		return
	}
	h.authThrottle.Reset(ip)

	// Use /v1/send's request shape and limits, with XRPC InvalidRequest errors.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSendBodySize+1))
	if err != nil {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "failed to read request body")
		return
	}
	if len(body) > maxSendBodySize {
		xrpcError(w, http.StatusRequestEntityTooLarge, "InvalidRequest", "request body exceeds 1 MiB limit")
		return
	}

	var req sendRequest
	if err := json.Unmarshal(body, &req); err != nil {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "invalid JSON: "+err.Error())
		return
	}

	if req.From == "" {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "from is required")
		return
	}
	if req.Subject == "" {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "subject is required")
		return
	}
	if req.Text == "" && req.HTML == "" {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "at least one of text or html is required")
		return
	}

	// Reject CR/LF in fields that become headers.
	if containsCRLF(req.From) || containsCRLF(req.Subject) || containsCRLF(req.ReplyTo) || containsCRLF(req.Category) {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "header fields must not contain newlines")
		return
	}
	for k, v := range req.Headers {
		if containsCRLF(k) || containsCRLF(v) {
			xrpcError(w, http.StatusBadRequest, "InvalidRequest", "custom header names/values must not contain newlines")
			return
		}
	}

	recipients, err := parseSendTo(req.To)
	if err != nil {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	if len(recipients) == 0 {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "to must contain at least one recipient")
		return
	}
	if len(recipients) > 50 {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "maximum 50 recipients per request")
		return
	}
	for _, rcpt := range recipients {
		if containsCRLF(rcpt) {
			xrpcError(w, http.StatusBadRequest, "InvalidRequest", "recipient addresses must not contain newlines")
			return
		}
	}

	sender, err := parseSendFrom(req.From)
	if err != nil {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	senderDomain := strings.ToLower(sender.Address[strings.LastIndexByte(sender.Address, '@')+1:])

	// Require an active grant for the verified issuer and exact From domain.
	// Missing or revoked grants share one response without listing other grants.
	grant, ok, err := h.accounts.ActiveGrant(r.Context(), claims.Issuer, senderDomain)
	if err != nil {
		log.Printf("xrpc_send.grant_lookup_error: app=%s domain=%s error=%v", claims.Issuer, senderDomain, err)
		xrpcError(w, http.StatusServiceUnavailable, "InternalError", "internal error")
		return
	}
	if !ok {
		xrpcError(w, http.StatusForbidden, "GrantRequired",
			fmt.Sprintf("no active app grant for %s on domain %s — the domain owner must create one under /account/app-grants", claims.Issuer, senderDomain))
		return
	}

	// Load the granting member's credentials and deletion state only after
	// authenticating the service JWT and grant. Check applies Osprey policy.
	mwd, err := h.Lookup(r.Context(), grant.MemberDID)
	if err != nil {
		var smtpErr *smtp.SMTPError
		if errors.As(err, &smtpErr) {
			// Hide member-facing lookup denial details from the third-party app.
			log.Printf("xrpc_send.member_blocked: did=%s app=%s code=%d", grant.MemberDID, claims.Issuer, smtpErr.Code)
			xrpcError(w, http.StatusForbidden, "AccountUnavailable", "granting member's account cannot send right now")
			return
		}
		log.Printf("xrpc_send.lookup_error: did=%s error=%v", grant.MemberDID, err)
		xrpcError(w, http.StatusServiceUnavailable, "InternalError", "internal error")
		return
	}
	if mwd == nil {
		xrpcError(w, http.StatusForbidden, "GrantRequired", "the granting member no longer exists")
		return
	}

	switch mwd.Status {
	case relaystore.StatusSuspended:
		xrpcError(w, http.StatusForbidden, "AccountSuspended", "granting member's account is suspended")
		return
	case relaystore.StatusPending:
		xrpcError(w, http.StatusForbidden, "AccountPending", "granting member's account is pending approval")
		return
	}

	// Recheck enrollment because a grant may outlive domain removal. Do not
	// list the member's other domains to the third-party app.
	var matched *relay.DomainInfo
	for i := range mwd.Domains {
		if strings.EqualFold(mwd.Domains[i].Domain, senderDomain) {
			matched = &mwd.Domains[i]
			break
		}
	}
	if matched == nil {
		log.Printf("xrpc_send.domain_gone: did=%s app=%s domain=%s", mwd.DID, claims.Issuer, senderDomain)
		xrpcError(w, http.StatusForbidden, "GrantRequired",
			fmt.Sprintf("domain %s is no longer registered to the granting member", senderDomain))
		return
	}

	// Use the same member/domain fields and submission pipeline as /v1/send.
	authMember := buildSendAuthMember(mwd, matched)

	if err := h.Check(r.Context(), authMember, sender.Address, recipients[0]); err != nil {
		code := classifySendError(err)
		if code.code == "INTERNAL_ERROR" {
			log.Printf("xrpc_send.check_error: did=%s app=%s error=%v", mwd.DID, claims.Issuer, err)
			xrpcError(w, code.status, code.code, "internal error")
		} else {
			xrpcError(w, code.status, code.code, err.Error())
		}
		return
	}

	msgData, err := buildRFC5322(req, matched.Domain)
	if err != nil {
		xrpcError(w, http.StatusBadRequest, "InvalidRequest", "failed to build message")
		return
	}

	outcomes, err := h.AcceptWithOutcomes(r.Context(), authMember, sender.Address, recipients, msgData)
	if err != nil {
		code := classifySendError(err)
		if code.code == "INTERNAL_ERROR" {
			log.Printf("xrpc_send.submit_error: did=%s app=%s error=%v", mwd.DID, claims.Issuer, err)
			xrpcError(w, code.status, code.code, "internal error")
		} else {
			xrpcError(w, code.status, code.code, err.Error())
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
	log.Printf("xrpc_send.accepted: did=%s app=%s domain=%s recipients=%d accepted=%d rejected=%d",
		mwd.DID, claims.Issuer, matched.Domain, len(recipients), len(resp.Accepted), len(resp.Rejected))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}
