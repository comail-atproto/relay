// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
)

type DomainStatusInfo struct {
	Domain        string `json:"domain"`
	EmailVerified bool   `json:"emailVerified"`
}

type MemberStatusResponse struct {
	DID             string             `json:"did"`
	Domains         []DomainStatusInfo `json:"domains"`
	Status          string             `json:"status"`
	SuspendReason   string             `json:"suspendReason,omitempty"`
	SendCount       int64              `json:"sendCount"`
	HourlyLimit     int                `json:"hourlyLimit"`
	DailyLimit      int                `json:"dailyLimit"`
	TermsAcceptedAt string             `json:"termsAcceptedAt,omitempty"`
	TermsVersion    string             `json:"termsVersion,omitempty"`
	// WarmingOverride pins warming|ramping|warmed; empty uses the account-age curve.
	WarmingOverride string `json:"warmingOverride,omitempty"`
	CreatedAt       string `json:"createdAt"`
}

func (a *API) handleMember(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/admin/member/")
	parts := strings.SplitN(path, "/", 2)
	did := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	if did == "" {
		http.Error(w, "did required in path", http.StatusBadRequest)
		return
	}
	if !didpkg.Valid(did) {
		http.Error(w, "invalid DID format", http.StatusBadRequest)
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		a.handleMemberStatus(w, r, did)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (a *API) handleMemberStatus(w http.ResponseWriter, r *http.Request, did string) {
	member, domains, err := a.store.GetMemberWithDomains(r.Context(), did)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if member == nil {
		http.Error(w, "member not found", http.StatusNotFound)
		return
	}

	// Repeat the account email-verification state to preserve the per-domain JSON field.
	domainInfos := make([]DomainStatusInfo, len(domains))
	for i, d := range domains {
		domainInfos[i] = DomainStatusInfo{Domain: d.Domain, EmailVerified: member.EmailVerified}
	}

	var termsAcceptedAt string
	if !member.TermsAcceptedAt.IsZero() {
		termsAcceptedAt = member.TermsAcceptedAt.Format(time.RFC3339)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(MemberStatusResponse{
		DID:             member.DID,
		Domains:         domainInfos,
		Status:          member.Status,
		SuspendReason:   member.SuspendReason,
		SendCount:       member.SendCount,
		HourlyLimit:     member.HourlyLimit,
		DailyLimit:      member.DailyLimit,
		TermsAcceptedAt: termsAcceptedAt,
		TermsVersion:    member.TermsVersion,
		WarmingOverride: member.WarmingOverride,
		CreatedAt:       member.CreatedAt.Format(time.RFC3339),
	})
}

func (a *API) handleListMembers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.requireAuth(w, r) {
		return
	}

	members, err := a.store.ListMembersWithDomains(r.Context())
	if err != nil {
		log.Printf("admin.list_members: error=%v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	resp := make([]MemberStatusResponse, len(members))
	for i, m := range members {
		domainInfos := make([]DomainStatusInfo, len(m.Domains))
		for j, d := range m.Domains {
			domainInfos[j] = DomainStatusInfo{Domain: d}
		}
		var termsAcceptedAt string
		if !m.TermsAcceptedAt.IsZero() {
			termsAcceptedAt = m.TermsAcceptedAt.Format(time.RFC3339)
		}
		resp[i] = MemberStatusResponse{
			DID:             m.DID,
			Domains:         domainInfos,
			Status:          m.Status,
			SuspendReason:   m.SuspendReason,
			SendCount:       m.SendCount,
			HourlyLimit:     m.HourlyLimit,
			DailyLimit:      m.DailyLimit,
			TermsAcceptedAt: termsAcceptedAt,
			TermsVersion:    m.TermsVersion,
			WarmingOverride: m.WarmingOverride,
			CreatedAt:       m.CreatedAt.Format(time.RFC3339),
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string][]MemberStatusResponse{"members": resp})
}
