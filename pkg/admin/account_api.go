// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Account endpoints expose typed store operations to the Accounts frontend
// over the private, service-authenticated API. Contact verification belongs to Accounts.
// Callers must bind member DIDs to their authenticated sessions; domain and
// record ownership checks below protect the operations that require them.
//
// Store types use base64 byte slices and RFC3339 timestamps. Administrative
// callers retain the private transport contract; scoped Builders callers receive
// public DKIM records without signing keys or SMTP key hashes. Error keys let
// Accounts reconstruct store sentinels for errors.Is; store failures use generic
// 500 responses.

// errorResponse carries the key Accounts uses to reconstruct store errors.
type errorResponse struct {
	Error string `json:"error"`
}

// Error keys are part of the private account API contract.
const (
	sentinelMemberNotFoundKey         = "member_not_found"
	sentinelSignupBlockedByStatus     = "signup_blocked_by_status"
	sentinelMemberDomainNotFoundKey   = "member_domain_not_found"
	sentinelPendingEnrollmentNotFound = "pending_enrollment_not_found"
	sentinelEmailVerifyExpiredKey     = "email_verify_expired"
	sentinelEmailVerifyTokenMismatch  = "email_verify_token_mismatch"
	sentinelEmailAlreadyVerified      = "email_already_verified"
	sentinelAPIKeyNotFoundKey         = "api_key_not_found"
	// Missing reports, wrong domains and ownership failures share this 404 key.
	sentinelDMARCReportNotFound = "dmarc_report_not_found"
	// Missing and foreign endpoints share this 404 key to hide existence.
	sentinelInboundWebhookNotFound = "inbound_webhook_not_found"
	// sentinelAliasNotFound is the 404 body for a missing, cross-DID,
	// revoked, or disabled alias on an active-only mutation.
	sentinelAliasNotFound             = "alias_not_found"
	sentinelTooManyInboundWebhooks    = "too_many_inbound_webhook_endpoints"
	sentinelInvalidInboundPayloadMode = "invalid_inbound_payload_mode"
	// Missing and foreign routes share this 404 key to hide existence.

	sentinelTestSendVerificationPending = "test_send_verification_pending"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, key string) {
	writeJSON(w, status, errorResponse{Error: key})
}

// pathTail returns the path after prefix, or an empty string on mismatch.
func pathTail(path, prefix string) string {
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	return strings.TrimPrefix(path, prefix)
}

// handleAccountMember dispatches member operations under /admin/account/member/{did}.
func (a *API) handleAccountMember(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	rest := pathTail(r.URL.Path, "/admin/account/member/")
	if rest == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if did, suffix, found := strings.Cut(rest, "/"); found && (suffix == "deletion" || suffix == "data-export") {
		a.serveMemberPrivacy(w, r, did, suffix)
		return
	}
	if did, suffix, found := strings.Cut(rest, "/"); found && (suffix == "webhooks" || strings.HasPrefix(suffix, "webhooks/")) {
		a.serveOutboundWebhooks(w, r, did)
		return
	}
	if did, suffix, found := strings.Cut(rest, "/"); found && did != "" {
		switch suffix {
		case "marque-purchases":
			a.serveMarquePurchases(w, r, did)
			return
		case "marque-probe":
			a.serveMarqueProbe(w, r, did)
			return
		}
	}
	if did, ok := strings.CutSuffix(rest, "/console-policy"); ok && did != "" {
		a.serveConsolePolicy(w, r, did)
		return
	}
	if did, ok := strings.CutSuffix(rest, "/domain-gate"); ok && did != "" {
		a.serveMemberDomainGate(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/domains"); idx > 0 && rest[idx:] == "/domains" {
		did := rest[:idx]
		a.serveListMemberDomains(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/api-keys"); idx > 0 && rest[idx:] == "/api-keys" {
		did := rest[:idx]
		a.serveAPIKeys(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/pending-count"); idx > 0 && rest[idx:] == "/pending-count" {
		did := rest[:idx]
		a.servePendingCount(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/pending-list"); idx > 0 && rest[idx:] == "/pending-list" {
		did := rest[:idx]
		a.servePendingList(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/test-send"); idx > 0 && rest[idx:] == "/test-send" {
		did := rest[:idx]
		a.serveTestSend(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/deliverability"); idx > 0 && rest[idx:] == "/deliverability" {
		did := rest[:idx]
		a.serveDeliverability(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/dmarc"); idx > 0 && rest[idx:] == "/dmarc" {
		did := rest[:idx]
		a.serveDMARCHealth(w, r, did)
		return
	}
	// Report detail requires one nonempty ID segment; other shapes fall through.
	if idx := strings.Index(rest, "/dmarc-report/"); idx > 0 {
		did := rest[:idx]
		reportSeg := rest[idx+len("/dmarc-report/"):]
		if reportSeg != "" && !strings.Contains(reportSeg, "/") {
			a.serveDMARCReportDetail(w, r, did, reportSeg)
			return
		}
	}
	if idx := strings.LastIndex(rest, "/monthly-count"); idx > 0 && rest[idx:] == "/monthly-count" {
		did := rest[:idx]
		a.serveMonthlyMessageCount(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/sent-emails-domains"); idx > 0 && rest[idx:] == "/sent-emails-domains" {
		did := rest[:idx]
		a.serveSentEmailsDomains(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/sent-emails"); idx > 0 && rest[idx:] == "/sent-emails" {
		did := rest[:idx]
		a.serveSentEmails(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/events"); idx > 0 && rest[idx:] == "/events" {
		did := rest[:idx]
		a.serveMemberEvents(w, r, did)
		return
	}
	if did, ok := strings.CutSuffix(rest, "/complaints"); ok && did != "" {
		relay.ServeMemberComplaints(w, r, a.store, a.accounts, did, relay.APIKeyMatch{AllDomains: true})
		return
	}
	if idx := strings.LastIndex(rest, "/bounces"); idx > 0 && rest[idx:] == "/bounces" {
		did := rest[:idx]
		a.serveBounces(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/suppressions"); idx > 0 && rest[idx:] == "/suppressions" {
		did := rest[:idx]
		a.serveSuppressions(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/sender-reputation"); idx > 0 && rest[idx:] == "/sender-reputation" {
		did := rest[:idx]
		a.serveSenderReputation(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/dmarc-pass-rate"); idx > 0 && rest[idx:] == "/dmarc-pass-rate" {
		did := rest[:idx]
		a.serveDMARCPassRate(w, r, did)
		return
	}
	if idx := strings.LastIndex(rest, "/rate-count"); idx > 0 && rest[idx:] == "/rate-count" {
		did := rest[:idx]
		a.serveRateCount(w, r, did)
		return
	}
	// Webhook endpoints are bound to addresses through inbound routes.
	if idx := strings.Index(rest, "/inbound-webhooks"); idx > 0 {
		did := rest[:idx]
		sub := rest[idx+len("/inbound-webhooks"):]
		a.serveInboundWebhooks(w, r, did, sub)
		return
	}
	if idx := strings.Index(rest, "/app-grants"); idx > 0 {
		a.serveMemberAppGrants(w, r, rest[:idx], rest[idx+len("/app-grants"):])
		return
	}
	if idx := strings.Index(rest, "/aliases"); idx > 0 {
		did := rest[:idx]
		sub := rest[idx+len("/aliases"):]
		a.serveMemberAliases(w, r, did, sub)
		return
	}
	if idx := strings.Index(rest, "/inbound-routes"); idx > 0 {
		did := rest[:idx]
		sub := rest[idx+len("/inbound-routes"):]
		if sub != "" {
			http.NotFound(w, r)
			return
		}
		a.serveInboundRoutesCollection(w, r, did)
		return
	}
	if strings.Contains(rest, "/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.serveGetMember(w, r, rest)
}

func (a *API) serveMemberDomainGate(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.isBuildersRequest(r) {
		verified, ok := buildersAccountSession(r)
		if !ok || verified.DID != did {
			http.Error(w, "account access denied", http.StatusForbidden)
			return
		}
	}
	member, err := a.store.GetMember(r.Context(), did)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	cap, reason := EffectiveDomainCapForAccount(member)
	writeJSON(w, http.StatusOK, struct {
		DomainCap int    `json:"domainCap"`
		Reason    string `json:"reason"`
	}{DomainCap: cap, Reason: reason})
}

// serveGetMember maps a missing store row to the member-not-found sentinel.
func (a *API) serveGetMember(w http.ResponseWriter, r *http.Request, did string) {
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	m, err := a.store.GetMember(r.Context(), did)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if m == nil {
		writeError(w, http.StatusNotFound, sentinelMemberNotFoundKey)
		return
	}
	if a.isBuildersRequest(r) {
		writeJSON(w, http.StatusOK, buildersMember(m))
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// serveListMemberDomains returns an empty array when the member has no domains.
func (a *API) serveListMemberDomains(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domains, err := a.store.ListMemberDomains(r.Context(), did)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if domains == nil {
		domains = []relaystore.MemberDomain{}
	}
	if a.isBuildersRequest(r) {
		projected := make([]buildersDomainResponse, 0, len(domains))
		for i := range domains {
			projected = append(projected, *buildersDomain(&domains[i]))
		}
		writeJSON(w, http.StatusOK, projected)
		return
	}
	writeJSON(w, http.StatusOK, domains)
}

// handleAccountDomain serves the scoped domain projections.
func (a *API) handleAccountDomain(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	domain := pathTail(r.URL.Path, "/admin/account/domain/")
	if inboundDomain, ok := strings.CutSuffix(domain, "/inbound-policy"); ok && a.isBuildersRequest(r) {
		a.serveInboundPolicy(w, r, inboundDomain)
		return
	}
	if pendingDomain, ok := strings.CutSuffix(domain, "/verify-state"); ok && a.isBuildersRequest(r) {
		a.serveConsoleVerifyState(w, r, pendingDomain)
		return
	}
	if stateDomain, ok := strings.CutSuffix(domain, "/console-state"); ok && a.isBuildersRequest(r) {
		a.serveConsoleDomainState(w, r, stateDomain)
		return
	}
	if rotationDomain, ok := strings.CutSuffix(domain, "/dkim-rotation"); ok && a.isBuildersRequest(r) {
		a.serveOwnerDKIMRotation(w, r, rotationDomain, "")
		return
	}
	for _, action := range []string{"stage", "activate", "rollback", "retire"} {
		if rotationDomain, ok := strings.CutSuffix(domain, "/dkim-rotation/"+action); ok && a.isBuildersRequest(r) {
			a.serveOwnerDKIMRotation(w, r, rotationDomain, action)
			return
		}
	}
	if domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.serveGetAccountDomain(w, r, domain)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) serveGetAccountDomain(w http.ResponseWriter, r *http.Request, domain string) {
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if md == nil {
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	if a.isBuildersRequest(r) {
		verified, ok := buildersAccountSession(r)
		if !ok || verified.DID != md.DID {
			writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
			return
		}
		writeJSON(w, http.StatusOK, buildersDomain(md))
		return
	}
	writeJSON(w, http.StatusOK, md)
}

// handleAccountPendingEnrollment looks up the caller's raw secret, which the
// store hashes internally. The returned enrollment stays on the private,
// admin-token-authenticated transport.
func (a *API) handleAccountPendingEnrollment(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := pathTail(r.URL.Path, "/admin/account/pending-enrollment/")
	if token == "" {
		http.Error(w, "token required", http.StatusBadRequest)
		return
	}
	pe, err := a.store.GetPendingEnrollment(r.Context(), token)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if pe == nil {
		writeError(w, http.StatusNotFound, sentinelPendingEnrollmentNotFound)
		return
	}
	writeJSON(w, http.StatusOK, pe)
}

// apiKeyDTO omits the key hash. Timestamps use RFC3339 UTC; unset last-use
// and revocation times are empty strings.
type apiKeyDTO struct {
	ID          string `json:"id"`
	MemberDID   string `json:"memberDid"`
	Name        string `json:"name"`
	ScopeDomain string `json:"scopeDomain"`
	AllDomains  bool   `json:"allDomains"`
	CreatedAt   string `json:"createdAt"`
	LastUsedAt  string `json:"lastUsedAt"`
	Revoked     bool   `json:"revoked"`
	RevokedAt   string `json:"revokedAt"`
}

func (a *API) serveAPIKeys(w http.ResponseWriter, r *http.Request, did string) {
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.serveListAPIKeys(w, r, did)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveListAPIKeys includes revoked keys and returns an empty array for no keys.
func (a *API) serveListAPIKeys(w http.ResponseWriter, r *http.Request, did string) {
	keys, err := a.store.ListAPIKeys(r.Context(), did)
	if err != nil {
		log.Printf("admin.list_api_keys: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	out := make([]apiKeyDTO, 0, len(keys))
	for _, k := range keys {
		dto := apiKeyDTO{
			ID:          k.ID,
			MemberDID:   k.MemberDID,
			Name:        k.Name,
			ScopeDomain: k.ScopeDomain,
			AllDomains:  k.AllDomains(),
			CreatedAt:   k.CreatedAt.UTC().Format(time.RFC3339),
			Revoked:     k.Revoked(),
		}
		if !k.LastUsedAt.IsZero() {
			dto.LastUsedAt = k.LastUsedAt.UTC().Format(time.RFC3339)
		}
		if !k.RevokedAt.IsZero() {
			dto.RevokedAt = k.RevokedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) servePendingCount(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	n, err := a.store.CountActivePendingEnrollments(r.Context(), did)
	if err != nil {
		log.Printf("account.pending_count: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"count": n})
}

// servePendingList returns active enrollments for the member's Resume/Cancel actions.
func (a *API) servePendingList(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	rows, err := a.store.ListActivePendingEnrollmentsByDID(r.Context(), did)
	if err != nil {
		log.Printf("account.pending_list: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []*relaystore.PendingEnrollment{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// ErrMemberSuspendedTestSend maps suspended dashboard sends to HTTP 403.
var ErrMemberSuspendedTestSend = errors.New("member suspended: dashboard test-send blocked")

// ErrMemberPendingTestSend maps pending-approval dashboard sends to HTTP 403.
var ErrMemberPendingTestSend = errors.New("member pending operator approval: dashboard test-send blocked")

// SendTestEmail blocks suspended/pending members, sends through warmup, then
// records the result for receiver authentication checks. A recording failure
// is logged without failing an email that was already sent.
func (a *API) SendTestEmail(ctx context.Context, did, domain, recipient string) error {
	// Match SMTP's suspended/pending restrictions before checking warmup wiring,
	// so missing deployment configuration cannot mask the member's status.
	member, err := a.accounts.GetMember(ctx, did)
	if err != nil {
		return fmt.Errorf("get member: %w", err)
	}
	if member == nil {
		return fmt.Errorf("member %s not found", did)
	}
	switch member.Status {
	case relaystore.StatusSuspended:
		log.Printf("account.send_test_blocked: did=%s status=suspended", loghash.ForLog(did))
		return ErrMemberSuspendedTestSend
	case relaystore.StatusPending:
		log.Printf("account.send_test_blocked: did=%s status=pending", loghash.ForLog(did))
		return ErrMemberPendingTestSend
	}
	if a.warmup == nil {
		return fmt.Errorf("warmup not configured")
	}
	messageID, err := a.warmup.SendTestEmail(ctx, did, domain, recipient)
	if err != nil {
		return err
	}
	if _, recErr := a.store.RecordSendTest(ctx, domain, recipient, messageID, time.Now()); recErr != nil {
		log.Printf("account.send_test_record_error: did=%s domain=%s recipient=%s message_id=%s err=%v",
			loghash.ForLog(did), domain, loghash.Recipient(recipient), messageID, recErr)
	}
	return nil
}

func (a *API) serveTestSend(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}

	var req struct {
		Domain    string `json:"domain"`
		Recipient string `json:"recipient"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Domain == "" || req.Recipient == "" {
		http.Error(w, "domain and recipient required", http.StatusBadRequest)
		return
	}

	address, err := mail.ParseAddress(req.Recipient)
	if err != nil || strings.ContainsAny(req.Recipient, "\r\n") || strings.ContainsAny(req.Domain, "\r\n") {
		http.Error(w, "invalid recipient or domain", http.StatusBadRequest)
		return
	}
	req.Recipient = address.Address
	if !a.testSendLimiter.Allow(did) {
		w.Header().Set("Retry-After", strconv.Itoa(int(a.testSendLimiter.RetryAfter(did).Seconds())+1))
		http.Error(w, "too many test sends", http.StatusTooManyRequests)
		return
	}

	if err := a.SendTestEmail(r.Context(), did, req.Domain, req.Recipient); err != nil {
		log.Printf("account.test_send: did=%s domain=%s to=%s error=%v", loghash.ForLog(did), req.Domain, loghash.Recipient(req.Recipient), err)
		switch {
		case errors.Is(err, ErrMemberSuspendedTestSend):
			http.Error(w, "account suspended", http.StatusForbidden)
		case errors.Is(err, ErrMemberPendingTestSend):
			http.Error(w, "account pending operator approval", http.StatusForbidden)
		case errors.Is(err, relay.ErrRequiredLabelsMissing):
			writeError(w, http.StatusForbidden, sentinelTestSendVerificationPending)
		case errors.Is(err, relay.ErrLabelerUnavailable):
			writeError(w, http.StatusServiceUnavailable, "test_send_verification_unavailable")
		default:
			http.Error(w, "test send failed", http.StatusInternalServerError)
		}
		return
	}

	log.Printf("account.test_send: did=%s domain=%s to=%s ok", loghash.ForLog(did), req.Domain, loghash.Recipient(req.Recipient))
	w.WriteHeader(http.StatusNoContent)
}

// serveDeliverability returns the 14-day metrics for an owned domain.
// The metrics query does not check domain ownership, so this handler must.
// Missing and foreign domains share a 404; empty data remains non-null.
func (a *API) serveDeliverability(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain query parameter required", http.StatusBadRequest)
		return
	}
	// Check ownership before reading domain metrics; hide missing and foreign domains.
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		log.Printf("account.deliverability_admin: did=%s domain=%s get_error=%v", loghash.ForLog(did), domain, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if md == nil || !strings.EqualFold(md.DID, did) {
		if md != nil {
			log.Printf("account.deliverability_admin: did=%s domain=%s cross_did_attempt owner=%s", loghash.ForLog(did), domain, loghash.ForLog(md.DID))
		}
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	data, err := a.store.GetDeliverability(r.Context(), did, domain)
	if err != nil {
		log.Printf("account.deliverability_admin: did=%s domain=%s error=%v", loghash.ForLog(did), domain, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if data == nil {
		// Preserve a non-null response even if the store returns nil.
		data = &relaystore.DeliverabilityStoreData{DailySends: []int64{}}
	}
	writeJSON(w, http.StatusOK, data)
}

// serveDMARCHealth returns the 7/30-day health of an owned domain.
// RecentReports is a domain-only query: check ownership before reading reporter
// addresses or organization names. Missing and foreign domains share a 404;
// empty data remains non-null.
func (a *API) serveDMARCHealth(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain query parameter required", http.StatusBadRequest)
		return
	}
	// Check ownership before the domain-only report query can expose reporter data.
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		log.Printf("account.dmarc_admin: did=%s domain=%s get_error=%v", loghash.ForLog(did), domain, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if md == nil || !strings.EqualFold(md.DID, did) {
		if md != nil {
			log.Printf("account.dmarc_admin: did=%s domain=%s cross_did_attempt owner=%s", loghash.ForLog(did), domain, loghash.ForLog(md.DID))
		}
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	data, err := a.store.GetDMARCHealth(r.Context(), did, domain)
	if err != nil {
		log.Printf("account.dmarc_admin: did=%s domain=%s error=%v", loghash.ForLog(did), domain, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if data == nil {
		data = &relaystore.DMARCHealthStoreData{
			DailyCounts:   []relaystore.DMARCDailyCount{},
			RecentReports: []relaystore.DMARCReportMeta{},
		}
	}
	writeJSON(w, http.StatusOK, data)
}

// serveDMARCReportDetail returns a report with its records. The store checks
// DID, domain and report ownership together. Missing reports, ownership failures
// and invalid IDs share the same 404 key. The caller must bind the path DID to
// its session; report records are an array even when empty.
func (a *API) serveDMARCReportDetail(w http.ResponseWriter, r *http.Request, did, reportSeg string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain query parameter required", http.StatusBadRequest)
		return
	}
	reportID, err := strconv.ParseInt(reportSeg, 10, 64)
	if err != nil || reportID <= 0 {
		writeError(w, http.StatusNotFound, sentinelDMARCReportNotFound)
		return
	}
	row, err := a.store.GetDMARCReportForMember(r.Context(), did, domain, reportID)
	if err != nil {
		log.Printf("account.dmarc_report_admin: did=%s domain=%s id=%d error=%v", loghash.ForLog(did), domain, reportID, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if row == nil {
		writeError(w, http.StatusNotFound, sentinelDMARCReportNotFound)
		return
	}
	// Preserve the array shape expected by Accounts when a report has no records.
	if row.Records == nil {
		row.Records = []relaystore.DMARCRecordRow{}
	}
	writeJSON(w, http.StatusOK, row)
}

// serveMonthlyMessageCount reports activity in a UTC calendar month; it
// imposes no monthly cap. The caller must supply its authenticated session DID.
func (a *API) serveMonthlyMessageCount(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	yearStr := r.URL.Query().Get("year")
	monthStr := r.URL.Query().Get("month")
	year, err := strconv.Atoi(yearStr)
	if err != nil || year < 1 {
		http.Error(w, "year query parameter required (positive integer)", http.StatusBadRequest)
		return
	}
	monthInt, err := strconv.Atoi(monthStr)
	if err != nil || monthInt < 1 || monthInt > 12 {
		http.Error(w, "month query parameter required (1..12)", http.StatusBadRequest)
		return
	}
	count, err := a.store.GetMemberMonthlyMessageCount(r.Context(), did, year, time.Month(monthInt))
	if err != nil {
		log.Printf("account.monthly_count_admin: did=%s year=%d month=%d error=%v", loghash.ForLog(did), year, monthInt, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Count int64 `json:"count"`
	}{Count: count})
}

// serveSentEmails returns member-scoped envelope metadata, newest first,
// without subjects or bodies. The caller binds the DID to its session and
// checks the feature flag. Store pagination defaults to 50, caps at 200 and
// floors offsets at zero; malformed query values use those defaults.
func (a *API) serveSentEmails(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	domain := r.URL.Query().Get("domain")
	status := r.URL.Query().Get("status")
	msgs, err := a.store.ListSentEmailsForMember(r.Context(), did,
		relaystore.SentEmailsFilter{Domain: domain, Status: status}, limit, offset)
	if err != nil {
		log.Printf("account.sent_emails_admin: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if msgs == nil {
		msgs = []relaystore.Message{}
	}
	writeJSON(w, http.StatusOK, msgs)
}

// serveSentEmailsDomains returns all distinct sender domains for the member,
// sorted ascending, so the filter includes domains beyond the current page.
func (a *API) serveSentEmailsDomains(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domains, err := a.store.DistinctSentEmailDomainsForMember(r.Context(), did)
	if err != nil {
		log.Printf("account.sent_emails_domains_admin: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if domains == nil {
		domains = []string{}
	}
	writeJSON(w, http.StatusOK, domains)
}

// serveMemberEvents returns member-scoped rule-evaluation events ordered by
// descending (event_timestamp, id), with next_cursor and has_more. The caller
// supplies its session DID and checks the feature flag. Invalid cursors start
// at the newest page.
func (a *API) serveMemberEvents(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	hasCursor, cursorTime, cursorID := decodeMemberEventsCursor(r.URL.Query().Get("cursor"))
	// One extra row determines whether an older page exists without a COUNT query.
	evs, err := a.store.ListEventsForSenderPage(r.Context(), did, hasCursor, cursorTime, cursorID, limit+1)
	if err != nil {
		log.Printf("account.member_events_admin: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	hasMore := len(evs) > limit
	if hasMore {
		evs = evs[:limit]
	}
	nextCursor := ""
	if hasMore && len(evs) > 0 {
		last := evs[len(evs)-1]
		nextCursor = encodeAdminEventsCursor(last.EventTimestamp, last.ID)
	}
	if evs == nil {
		evs = []relaystore.RelayEvent{}
	}
	writeJSON(w, http.StatusOK, eventsTwinResponse{
		Events:     evs,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	})
}

// eventsTwinResponse must match the Accounts client envelope and member-facing
// MemberEventsResponse. Events stays an array; next_cursor is empty when there
// is no older page.
type eventsTwinResponse struct {
	Events     []relaystore.RelayEvent `json:"events"`
	NextCursor string                  `json:"next_cursor"`
	HasMore    bool                    `json:"has_more"`
}

// encodeAdminEventsCursor uses the stable base64url("<unixNano>:<id>") format.
func encodeAdminEventsCursor(t time.Time, id int64) string {
	raw := strconv.FormatInt(t.UTC().UnixNano(), 10) + ":" + strconv.FormatInt(id, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeMemberEventsCursor accepts the format shared by the Accounts client.
// Empty or malformed cursors select the newest page.
func decodeMemberEventsCursor(s string) (ok bool, t time.Time, id int64) {
	if s == "" {
		return false, time.Time{}, 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return false, time.Time{}, 0
	}
	i := bytes.IndexByte(raw, ':')
	if i < 0 {
		return false, time.Time{}, 0
	}
	ns, err1 := strconv.ParseInt(string(raw[:i]), 10, 64)
	id, err2 := strconv.ParseInt(string(raw[i+1:]), 10, 64)
	if err1 != nil || err2 != nil {
		return false, time.Time{}, 0
	}
	return true, time.Unix(0, ns).UTC(), id
}

// serveBounces returns member-scoped envelope metadata without message content.
// The caller supplies its session DID and checks the feature flag. Store
// pagination defaults to 50, caps at 200 and floors offsets at zero. Malformed
// query values parse as zero and use those bounds.
func (a *API) serveBounces(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	bounces, err := a.store.ListBouncesForMember(r.Context(), did, limit, offset)
	if err != nil {
		log.Printf("account.bounces_admin: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if bounces == nil {
		bounces = []relaystore.BounceRecord{}
	}
	writeJSON(w, http.StatusOK, bounces)
}

// serveSuppressions returns member-scoped recipient, source and time metadata.
// The caller supplies its session DID and checks the feature flag. Store
// pagination defaults to 50, caps at 500 and floors offsets at zero. Malformed
// query values parse as zero and use those bounds.
func (a *API) serveSuppressions(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	sups, err := a.store.ListSuppressionsPage(r.Context(), did, limit, offset)
	if err != nil {
		log.Printf("account.suppressions_admin: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if sups == nil {
		sups = []relaystore.Suppression{}
	}
	writeJSON(w, http.StatusOK, sups)
}

// serveRateCount reports sends in one hourly/daily counter window. The caller
// supplies its session DID and the UTC hour/day start used by the limiter.
func (a *API) serveRateCount(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	window := r.URL.Query().Get("window")
	if window != relaystore.WindowHourly && window != relaystore.WindowDaily {
		http.Error(w, "window query parameter required (hourly|daily)", http.StatusBadRequest)
		return
	}
	start, err := time.Parse(time.RFC3339, r.URL.Query().Get("start"))
	if err != nil {
		http.Error(w, "start query parameter required (RFC3339)", http.StatusBadRequest)
		return
	}
	count, err := a.store.GetRateCount(r.Context(), did, window, start.UTC())
	if err != nil {
		log.Printf("account.rate_count_admin: did=%s window=%s start=%s error=%v", loghash.ForLog(did), window, start.UTC().Format(time.RFC3339), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Count int `json:"count"`
	}{Count: count})
}

// serveSenderReputation returns send/bounce/complaint counts and suspension
// state, defaulting to the past 30 days. The caller supplies its session DID.
func (a *API) serveSenderReputation(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -30)
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "since query parameter must be RFC3339", http.StatusBadRequest)
			return
		}
		since = parsed.UTC()
	}
	rep, err := a.store.SenderReputation(r.Context(), did, since)
	if err != nil {
		log.Printf("account.sender_reputation_admin: did=%s since=%s error=%v", loghash.ForLog(did), since.Format(time.RFC3339), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if rep == nil {
		// Preserve a non-null response even if the store returns nil.
		rep = &relaystore.SenderReputation{DID: did, Since: since}
	}
	writeJSON(w, http.StatusOK, rep)
}

// serveDMARCPassRate returns domain authentication counts since an optional
// RFC3339 timestamp, defaulting to the past 30 days. This handler does not verify
// domain ownership. The caller must select domains from ListMemberDomains for
// its authenticated session DID.
func (a *API) serveDMARCPassRate(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		http.Error(w, "domain query parameter required", http.StatusBadRequest)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -30)
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "since query parameter must be RFC3339", http.StatusBadRequest)
			return
		}
		since = parsed.UTC()
	}
	rate, err := a.store.DMARCPassRateByDomain(r.Context(), did, domain, since)
	if err != nil {
		log.Printf("account.dmarc_pass_rate_admin: did=%s domain=%s since=%s error=%v", loghash.ForLog(did), domain, since.Format(time.RFC3339), err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rate)
}

// serveInboundWebhooks dispatches the collection and endpoint details.
// Inbound routes bind endpoints to addresses.
func (a *API) serveInboundWebhooks(w http.ResponseWriter, r *http.Request, did, sub string) {
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	switch {
	case sub == "":
		a.serveInboundWebhooksCollection(w, r, did)
	default:
		seg := strings.TrimPrefix(sub, "/")
		parts := strings.SplitN(seg, "/", 2)
		id, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "invalid endpoint id", http.StatusBadRequest)
			return
		}
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				a.serveInboundWebhookGet(w, r, did, id)
			case http.MethodDelete:
				a.serveInboundWebhookDisable(w, r, did, id)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// serveInboundWebhooksCollection handles GET (list) and POST (create)
// for /admin/account/member/{did}/inbound-webhooks.
func (a *API) serveInboundWebhooksCollection(w http.ResponseWriter, r *http.Request, did string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		rows, err := a.store.ListInboundWebhookEndpoints(r.Context(), did)
		if err != nil {
			log.Printf("account.inbound_webhooks.list: did=%s error=%v", loghash.ForLog(did), err)
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []*relaystore.InboundWebhookEndpoint{}
		}
		if a.isBuildersRequest(r) {
			projected := make([]buildersInboundWebhookResponse, 0, len(rows))
			for _, row := range rows {
				projected = append(projected, *buildersInboundWebhook(row))
			}
			writeJSON(w, http.StatusOK, projected)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	case http.MethodPost:
		var req struct {
			URL           string            `json:"url"`
			PayloadMode   string            `json:"payloadMode"`
			StaticHeaders map[string]string `json:"staticHeaders"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		ep := &relaystore.InboundWebhookEndpoint{
			OwnerDID:      did,
			URL:           req.URL,
			PayloadMode:   req.PayloadMode,
			StaticHeaders: req.StaticHeaders,
		}
		id, secret, err := a.store.CreateInboundWebhookEndpoint(r.Context(), ep)
		if errors.Is(err, relaystore.ErrTooManyInboundWebhookEndpoints) {
			writeError(w, http.StatusUnprocessableEntity, sentinelTooManyInboundWebhooks)
			return
		}
		if errors.Is(err, relaystore.ErrInvalidInboundPayloadMode) {
			writeError(w, http.StatusBadRequest, sentinelInvalidInboundPayloadMode)
			return
		}
		if err != nil {
			log.Printf("account.inbound_webhooks.create: did=%s error=%v", loghash.ForLog(did), err)
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":     id,
			"secret": secret,
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveInboundWebhookGet handles GET /admin/account/member/{did}/inbound-webhooks/{id}.
func (a *API) serveInboundWebhookGet(w http.ResponseWriter, r *http.Request, did string, id int64) {
	ep, err := a.store.GetInboundWebhookEndpoint(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrInboundWebhookEndpointNotFound) {
		writeError(w, http.StatusNotFound, sentinelInboundWebhookNotFound)
		return
	}
	if err != nil {
		log.Printf("account.inbound_webhooks.get: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if a.isBuildersRequest(r) {
		writeJSON(w, http.StatusOK, buildersInboundWebhook(ep))
		return
	}
	writeJSON(w, http.StatusOK, ep)
}

// serveInboundWebhookDisable handles DELETE /admin/account/member/{did}/inbound-webhooks/{id}.
func (a *API) serveInboundWebhookDisable(w http.ResponseWriter, r *http.Request, did string, id int64) {
	err := a.store.DisableInboundWebhookEndpoint(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrInboundWebhookEndpointNotFound) {
		writeError(w, http.StatusNotFound, sentinelInboundWebhookNotFound)
		return
	}
	if err != nil {
		log.Printf("account.inbound_webhooks.disable: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveMemberAliases projects the account’s aliases.
func (a *API) serveMemberAliases(w http.ResponseWriter, r *http.Request, did, sub string) {
	if did == "" {
		http.Error(w, "did required", http.StatusBadRequest)
		return
	}
	if sub != "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		rows, err := a.store.ListAliasesByMember(r.Context(), did)
		if err != nil {
			log.Printf("account.member_aliases.list: did=%s error=%v", loghash.ForLog(did), err)
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []relaystore.Alias{}
		}
		writeJSON(w, http.StatusOK, rows)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveInboundRoutesCollection projects the account’s inbound routes.
func (a *API) serveInboundRoutesCollection(w http.ResponseWriter, r *http.Request, did string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		rows, err := a.store.ListInboundRoutesByMember(r.Context(), did)
		if err != nil {
			log.Printf("account.inbound_routes.list: did=%s error=%v", loghash.ForLog(did), err)
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []*relaystore.InboundRoute{}
		}
		writeJSON(w, http.StatusOK, rows)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
