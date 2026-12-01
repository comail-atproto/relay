// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/internal/relay/authresults"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// ForwardToRequest is the JSON body shape for updating a domain's forward_to.
// An empty ForwardTo disables inbound forwarding for the domain.
type ForwardToRequest struct {
	ForwardTo string `json:"forwardTo"`
}

// handleDomain dispatches /admin/domain/{domain}/{action}.
func (a *API) handleDomain(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/admin/domain/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) < 2 || parts[0] == "" {
		http.Error(w, "path must be /admin/domain/{domain}/{action}", http.StatusBadRequest)
		return
	}
	domain := parts[0]
	action := parts[1]
	if !isValidDomain(domain) {
		http.Error(w, "invalid domain format", http.StatusBadRequest)
		return
	}

	switch {
	case action == "forward-to" && r.Method == http.MethodGet:
		a.handleDomainForwardToGet(w, r, domain)
	case action == "mark-eligible" && r.Method == http.MethodPost:
		a.handleDomainMarkEligible(w, r, domain, true)
	case action == "mark-ineligible" && r.Method == http.MethodPost:
		a.handleDomainMarkEligible(w, r, domain, false)
	case action == "warmup-eligible" && r.Method == http.MethodGet:
		a.handleDomainWarmupEligibleGet(w, r, domain)
	case action == "unpause" && r.Method == http.MethodPost:
		a.handleDomainUnpause(w, r, domain)
	case action == "send-test" && r.Method == http.MethodPost:
		a.handleDomainSendTest(w, r, domain)
	case action == "test-results" && r.Method == http.MethodGet:
		a.handleDomainListTestResults(w, r, domain)
	case action == "test-result" && r.Method == http.MethodPost:
		a.handleDomainUpdateTestResult(w, r, domain)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// handleDomainUnpause clears a domain's reputation pause after an operator
// has addressed the cause. Authentication is enforced by handleDomain before
// dispatch; UnpauseDomain emits the durable domain.unpaused transition.
func (a *API) handleDomainUnpause(w http.ResponseWriter, r *http.Request, domain string) {
	if err := a.store.UnpauseDomain(r.Context(), domain); err != nil {
		if strings.Contains(err.Error(), "not registered") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("admin.domain_unpause_error: domain=%s error=%v", domain, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	log.Printf("admin.domain_unpaused: domain=%s", domain)
	w.WriteHeader(http.StatusNoContent)
}

// handleDomainMarkEligible sets whether the scheduler may send from a domain.
// handleDomain authenticates the caller; each change is recorded in relay logs.
func (a *API) handleDomainMarkEligible(w http.ResponseWriter, r *http.Request, domain string, eligible bool) {
	if err := a.store.SetWarmupEligible(r.Context(), domain, eligible); err != nil {
		if strings.Contains(err.Error(), "not registered") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("admin.warmup_eligible_set_error: domain=%s eligible=%v error=%v", domain, eligible, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	log.Printf("admin.warmup_eligible_set: domain=%s eligible=%v", domain, eligible)
	w.WriteHeader(http.StatusNoContent)
}

// handleDomainSendTest uses warmup to send test@{domain} to ?receiver=.
// handleDomain authenticates the operator. Record the real Message-ID to
// correlate manually supplied receiver authentication results.
func (a *API) handleDomainSendTest(w http.ResponseWriter, r *http.Request, domain string) {
	receiver := strings.TrimSpace(r.URL.Query().Get("receiver"))
	if receiver == "" || !strings.Contains(receiver, "@") {
		http.Error(w, "receiver query param required, must be an email address", http.StatusBadRequest)
		return
	}
	if a.warmup == nil {
		http.Error(w, "warmup not configured — set WARMUP_SEED_ADDRESSES", http.StatusNotImplemented)
		return
	}

	member, _, err := a.accounts.GetMemberByDomain(r.Context(), domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if member == nil {
		http.Error(w, "domain not registered", http.StatusNotFound)
		return
	}

	messageID, err := a.warmup.SendTestEmail(r.Context(), member.DID, domain, receiver)
	if err != nil {
		log.Printf("admin.send_test_error: domain=%s receiver=%s did=%s error=%v", domain, receiver, loghash.ForLog(member.DID), err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if _, err := a.store.RecordSendTest(r.Context(), domain, receiver, messageID, time.Now()); err != nil {
		// The email was already sent; log recording failure without failing the request.
		log.Printf("admin.send_test_record_error: domain=%s receiver=%s error=%v", domain, receiver, err)
	}

	log.Printf("admin.send_test: domain=%s receiver=%s did=%s message_id=%s", domain, receiver, loghash.ForLog(member.DID), messageID)
	w.WriteHeader(http.StatusAccepted)
}

// handleDomainListTestResults returns retained receiver results newest first.
func (a *API) handleDomainListTestResults(w http.ResponseWriter, r *http.Request, domain string) {
	// Missing or nonpositive limits use the store default for retained rows.
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := a.store.ListSendTestResults(r.Context(), domain, limit)
	if err != nil {
		log.Printf("admin.test_results_list_error: domain=%s error=%v", domain, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	type respRow struct {
		ID             int64  `json:"id"`
		Domain         string `json:"domain"`
		Receiver       string `json:"receiver"`
		MessageID      string `json:"messageId"`
		SentAt         int64  `json:"sentAt"`
		FetchedAt      int64  `json:"fetchedAt"`
		DKIM           string `json:"dkim"`
		SPF            string `json:"spf"`
		DMARC          string `json:"dmarc"`
		RawAuthResults string `json:"rawAuthResults,omitempty"`
	}
	out := make([]respRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, respRow{
			ID: row.ID, Domain: row.Domain, Receiver: row.Receiver, MessageID: row.MessageID,
			SentAt: row.SentAt, FetchedAt: row.FetchedAt,
			DKIM: row.DKIMResult, SPF: row.SPFResult, DMARC: row.DMARCResult,
			RawAuthResults: row.RawAuthResults,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// handleDomainUpdateTestResult records a manually supplied Authentication-Results
// header for a test send identified by messageId. handleDomain authenticates
// the operator; the body contains messageId and authResults.
func (a *API) handleDomainUpdateTestResult(w http.ResponseWriter, r *http.Request, domain string) {
	var req struct {
		MessageID   string `json:"messageId"`
		AuthResults string `json:"authResults"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.MessageID == "" || req.AuthResults == "" {
		http.Error(w, "messageId and authResults required", http.StatusBadRequest)
		return
	}
	parsed := authresults.Parse(req.AuthResults)
	if err := a.store.UpdateSendTestResult(r.Context(), req.MessageID, parsed.DKIM, parsed.SPF, parsed.DMARC, req.AuthResults, time.Now()); err != nil {
		if strings.Contains(err.Error(), "no send_test_results row") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("admin.test_result_update_error: domain=%s messageId=%s error=%v", domain, req.MessageID, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	log.Printf("admin.test_result_update: domain=%s messageId=%s dkim=%s spf=%s dmarc=%s",
		domain, req.MessageID, parsed.DKIM, parsed.SPF, parsed.DMARC)

	// Enable warmup after two distinct receivers report DKIM pass. Eligibility
	// errors are logged without failing the persisted result; operators can
	// still use mark-eligible.
	if parsed.DKIMPass() {
		if flipped, err := a.maybeAutoFlipEligible(r.Context(), domain); err != nil {
			log.Printf("admin.auto_flip_error: domain=%s error=%v", domain, err)
		} else if flipped {
			log.Printf("admin.auto_flip: domain=%s warmup_eligible=1 (threshold met)", domain)
		}
	}

	_ = json.NewEncoder(w).Encode(parsed)
}

// maybeAutoFlipEligible enables warmup after two distinct receivers report
// DKIM pass. It returns false when the threshold is unmet or the domain is eligible.
func (a *API) maybeAutoFlipEligible(ctx context.Context, domain string) (bool, error) {
	const threshold = 2
	count, err := a.store.CountDistinctReceiversWithDKIMPass(ctx, domain)
	if err != nil {
		return false, fmt.Errorf("count receivers: %w", err)
	}
	if count < threshold {
		return false, nil
	}
	wasEligible, err := a.store.IsWarmupEligible(ctx, domain)
	if err != nil {
		return false, fmt.Errorf("check current eligibility: %w", err)
	}
	if wasEligible {
		return false, nil
	}
	if err := a.store.SetWarmupEligible(ctx, domain, true); err != nil {
		return false, fmt.Errorf("set eligible: %w", err)
	}
	return true, nil
}

func (a *API) handleDomainWarmupEligibleGet(w http.ResponseWriter, r *http.Request, domain string) {
	eligible, err := a.store.IsWarmupEligible(r.Context(), domain)
	if err != nil {
		if strings.Contains(err.Error(), "not registered") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("admin.warmup_eligible_get_error: domain=%s error=%v", domain, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Eligible bool `json:"eligible"`
	}{Eligible: eligible})
}

func (a *API) handleDomainForwardToGet(w http.ResponseWriter, r *http.Request, domain string) {
	d, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if d == nil {
		http.Error(w, "domain not registered", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(ForwardToRequest{ForwardTo: d.ForwardTo})
}
