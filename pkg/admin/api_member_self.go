// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// MemberSelfStatusResponse is the public status a member sees about themselves.
type MemberSelfStatusResponse struct {
	DID           string              `json:"did"`
	Status        string              `json:"status"`
	SuspendReason string              `json:"suspend_reason,omitempty"`
	Domains       []string            `json:"domains"`
	Labels        []string            `json:"labels,omitempty"`
	SendCount     int64               `json:"send_count"`
	HourlyLimit   int                 `json:"hourly_limit"`
	DailyLimit    int                 `json:"daily_limit"`
	CreatedAt     string              `json:"created_at"`
	Safety        *MemberSafetyStatus `json:"safety,omitempty"`
}

// SafetyPolicyProvider supplies authoritative Osprey policy for member status.
type SafetyPolicyProvider interface {
	GetPolicyAuthoritative(ctx context.Context, did string) (*relay.LabelPolicy, error)
}

// MemberSafetyStatus reports effective sending policy with stable reason codes.
type MemberSafetyStatus struct {
	StartedAt             string                   `json:"started_at,omitempty"`
	ExpiresAt             string                   `json:"expires_at,omitempty"`
	RecoveryMode          string                   `json:"recovery_mode,omitempty"`
	Support               relaystore.MemberSupport `json:"support,omitzero"`
	State                 string                   `json:"state"`
	SendingAllowed        bool                     `json:"sending_allowed"`
	Temporary             bool                     `json:"temporary"`
	ReasonCode            string                   `json:"reason_code,omitempty"`
	Reason                string                   `json:"reason,omitempty"`
	Source                string                   `json:"source"`
	HourlyLimitMultiplier float64                  `json:"hourly_limit_multiplier"`
	SkipWarming           bool                     `json:"skip_warming"`
}

// SetSafetyPolicyProvider wires the same enforcer used by SMTP submission.
func (a *API) SetSafetyPolicyProvider(provider SafetyPolicyProvider) {
	a.safetyPolicyProvider = provider
}

func (a *API) handleMemberSelfStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Use the SMTP API key only in Authorization; never place it in URLs
	// or access logs.
	did := r.URL.Query().Get("did")
	if did == "" {
		http.Error(w, `{"error":"did query parameter required"}`, http.StatusBadRequest)
		return
	}
	if !didpkg.Valid(did) {
		http.Error(w, `{"error":"invalid DID format"}`, http.StatusBadRequest)
		return
	}

	// Check the shared SMTP/HTTP source-IP failure budget before credential work.
	// Requests over the limit return 429.
	ip, ok := a.authThrottleAllowed(w, r)
	if !ok {
		return
	}

	apiKey := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		apiKey = strings.TrimPrefix(auth, "Bearer ")
	}
	if apiKey == "" {
		// Missing credentials consume the same guessing budget as invalid keys.
		a.recordAuthFailure(ip)
		http.Error(w, `{"error":"Authorization: Bearer <api_key> header required"}`, http.StatusUnauthorized)
		return
	}

	// Missing members and invalid keys share a response to hide enrollment state.
	member, domains, err := a.store.GetMemberWithDomains(r.Context(), did)
	if err != nil {
		log.Printf("member.self_status: did=%s error=%v", loghash.ForLog(did), err)
		http.Error(w, `{"error":"internal error"}`, http.StatusServiceUnavailable)
		return
	}
	if member == nil {
		// Reduce the timing difference between missing members and invalid keys.
		equalizeBcryptTiming(apiKey)
		a.recordAuthFailure(ip)
		http.Error(w, `{"error":"authentication failed"}`, http.StatusUnauthorized)
		return
	}

	// Account-status reads accept any valid key scope. Mutations enforce domain
	// scope separately. matchMemberAPIKey tries account-owned keys before legacy
	// domain hashes.
	match, ok, err := a.matchMemberAPIKey(r.Context(), member.DID, domains, apiKey)
	if err != nil {
		log.Printf("member.self_status: did=%s match_err=%v", loghash.ForLog(member.DID), err)
		http.Error(w, `{"error":"internal error"}`, http.StatusServiceUnavailable)
		return
	}
	if !ok {
		a.recordAuthFailure(ip)
		http.Error(w, `{"error":"authentication failed"}`, http.StatusUnauthorized)
		return
	}
	a.resetAuthFailure(ip)
	// Bound authenticated SQLite writes and live Osprey queries with per-member
	// request budgets and member/global concurrency caps. Failed guesses use
	// the separate source-IP throttle.
	release, retryAfter, ok := a.memberStatusGate.acquire(member.DID)
	if !ok {
		w.Header().Set("Retry-After", retryAfterHeader(retryAfter))
		http.Error(w, `{"error":"status query rate limit exceeded, retry shortly"}`, http.StatusTooManyRequests)
		return
	}
	defer release()
	// Stamp last-use synchronously within the request lifetime. Legacy keys
	// update the matched domain; named keys update their row. Errors are logged
	// without failing the status request.
	stampCtx, stampCancel := context.WithTimeout(r.Context(), 2*time.Second)
	if match.KeyID != "" {
		if err := a.store.UpdateAPIKeyLastUsed(stampCtx, match.KeyID); err != nil {
			log.Printf("member_self_status.api_key_last_used.update_error: did=%s key_id=%s error=%v", loghash.ForLog(member.DID), match.KeyID, err)
		}
	} else if err := a.store.UpdateDomainAPIKeyLastUsed(stampCtx, match.ScopeDomain); err != nil {
		log.Printf("member_self_status.api_key_last_used.update_error: did=%s domain=%s error=%v", loghash.ForLog(member.DID), match.ScopeDomain, err)
	}
	stampCancel()

	domainNames := make([]string, len(domains))
	for i, d := range domains {
		domainNames[i] = d.Domain
	}

	// Display labels are optional; authoritative sending policy is queried separately.
	var labels []string
	if a.labelChecker != nil {
		labels, _ = a.labelChecker.QueryLabels(r.Context(), did)
	}
	safety := a.memberSafetyStatus(r.Context(), member)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(MemberSelfStatusResponse{
		DID:           member.DID,
		Status:        member.Status,
		SuspendReason: member.SuspendReason,
		Domains:       domainNames,
		Labels:        labels,
		SendCount:     member.SendCount,
		HourlyLimit:   member.HourlyLimit,
		DailyLimit:    member.DailyLimit,
		CreatedAt:     member.CreatedAt.Format(time.RFC3339),
		Safety:        safety,
	})
}

// memberSafetyStatus is the /member/status projection of the effective
// sending decision (see evaluateMemberSafety). It uses the authoritative,
// cache-bypassing Osprey query, which the caller has already rate-limited
// through memberStatusGate, and keeps the legacy top-level status fields
// coherent with the safety result. member is request-local, so updating this
// response snapshot has no shared state or cache side effect.
func (a *API) memberSafetyStatus(ctx context.Context, member *relaystore.Member) *MemberSafetyStatus {
	if member == nil {
		return nil
	}
	var fetch safetyPolicyFetch
	if a.safetyPolicyProvider != nil {
		fetch = a.safetyPolicyProvider.GetPolicyAuthoritative
	}
	status, policyContext := a.evaluateMemberSafety(ctx, member.DID, fetch)
	// Keep the API-key endpoint's pinned legacy JSON contract. Rich lifecycle
	// and support fields belong to the authenticated account/domain console APIs.
	if status != nil {
		status.StartedAt = ""
		status.ExpiresAt = ""
		status.RecoveryMode = ""
		status.Support = relaystore.MemberSupport{}
	}
	if policyContext != nil {
		member.Status = policyContext.Status
		member.SuspendReason = policyContext.SuspendReason
		member.AccountClass = policyContext.AccountClass
	}
	return status
}

// handleMemberSelfDeliverability returns account metrics authenticated by an SMTP API key.
func (a *API) handleMemberSelfDeliverability(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	// Throttle before credential work. The validator records each failed
	// authentication once; a throttled request does not extend the window.
	ip, ok := a.authThrottleAllowed(w, r)
	if !ok {
		return
	}

	auth, herr := a.validateDeliverabilityRequest(r, ip)
	if herr != nil {
		http.Error(w, herr.Message, herr.Status)
		return
	}
	a.resetAuthFailure(ip)

	metrics, herr := a.queryDeliverabilityMetrics(r.Context(), auth.DID)
	if herr != nil {
		http.Error(w, herr.Message, herr.Status)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		DID           string   `json:"did"`
		Status        string   `json:"status"`
		Sent14d       int64    `json:"sent_14d"`
		Bounced14d    int64    `json:"bounced_14d"`
		Complaints14d int64    `json:"complaints_14d"`
		BounceRate    float64  `json:"bounce_rate"`
		DailySends    []int64  `json:"daily_sends"`
		HourlyLimit   int      `json:"hourly_limit"`
		DailyLimit    int      `json:"daily_limit"`
		Labels        []string `json:"labels"`
	}{
		DID:           auth.DID,
		Status:        auth.Member.Status,
		Sent14d:       metrics.Total,
		Bounced14d:    metrics.Bounced,
		Complaints14d: metrics.Complaints,
		BounceRate:    safeBounceRate(metrics.Total, metrics.Bounced),
		DailySends:    metrics.DailySends,
		HourlyLimit:   auth.Member.HourlyLimit,
		DailyLimit:    auth.Member.DailyLimit,
		Labels:        metrics.Labels,
	})
}

func safeBounceRate(total, bounced int64) float64 {
	if total == 0 {
		return 0.0
	}
	return float64(bounced) / float64(total)
}
