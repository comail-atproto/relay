// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Warming overrides require an audited reason for both POST and DELETE.
// The actor is the authenticated bearer caller ("machine"), never a body field.
// Clearing an absent override succeeds without an audit row.

// warmingOverrideBody requires Reason for both operations; DELETE ignores Tier.
type warmingOverrideBody struct {
	Tier   string `json:"tier"`
	Reason string `json:"reason"`
}

func decodeWarmingOverrideBody(w http.ResponseWriter, r *http.Request) (warmingOverrideBody, bool) {
	var req warmingOverrideBody
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body -- expected {\"tier\", \"reason\"}", http.StatusBadRequest)
		return req, false
	}
	req.Tier = strings.TrimSpace(req.Tier)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		http.Error(w, "reason required", http.StatusBadRequest)
		return req, false
	}
	return req, true
}

// resolveOverrideMember writes an error response and returns nil on failure.
func (a *API) resolveOverrideMember(w http.ResponseWriter, r *http.Request) *relaystore.Member {
	did := r.PathValue("did")
	if !didpkg.Valid(did) {
		http.Error(w, "invalid DID format", http.StatusBadRequest)
		return nil
	}
	member, err := a.store.GetMember(r.Context(), did)
	if err != nil {
		log.Printf("admin.warming_override: did=%s get_member_error=%v", loghash.ForLog(did), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil
	}
	if member == nil {
		http.Error(w, "member not found", http.StatusNotFound)
		return nil
	}
	return member
}

func (a *API) handleWarmingOverrideSet(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	req, ok := decodeWarmingOverrideBody(w, r)
	if !ok {
		return
	}
	if !relay.ValidWarmingTier(req.Tier) {
		http.Error(w, fmt.Sprintf("invalid tier %q (want one of warming, ramping, warmed)", req.Tier), http.StatusBadRequest)
		return
	}
	member := a.resolveOverrideMember(w, r)
	if member == nil {
		return
	}
	// Overrides must not reduce the member's natural account-age tier.
	if natural := relay.MemberTier(relay.DefaultWarmingConfig(), member.CreatedAt, time.Now().UTC()); !relay.TierAtLeast(req.Tier, natural) {
		http.Error(w, fmt.Sprintf("cannot set warming override %q below the account's natural tier %q (overrides may only advance or hold)", req.Tier, natural), http.StatusBadRequest)
		return
	}

	if err := a.store.SetMemberWarmingOverride(r.Context(), member.DID, req.Tier); err != nil {
		log.Printf("admin.warming_override: did=%s set_error=%v", loghash.ForLog(member.DID), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	actor := "machine"
	actorSource := "bearer"
	if _, err := a.store.InsertMemberReviewNote(r.Context(), &relaystore.MemberReviewNote{
		MemberDID: member.DID,
		Action:    relaystore.ReviewActionWarmingOverrideSet,
		Actor:     actor,
		Note:      fmt.Sprintf("warming override set to %q (was %q): %s", req.Tier, member.WarmingOverride, req.Reason),
	}); err != nil {
		log.Printf("admin.warming_override: did=%s audit_error=%v (override applied)", loghash.ForLog(member.DID), err)
		http.Error(w, "override applied but audit write failed", http.StatusInternalServerError)
		return
	}
	if err := a.store.RecordOperatorAction(r.Context(), actor, actorSource, "warming_override.set", member.DID, "tier set to "+req.Tier+": "+req.Reason); err != nil {
		log.Printf("admin.warming_override: did=%s action_audit_error=%v", loghash.ForLog(member.DID), err)
	}

	log.Printf("admin.warming_override: did=%s tier=%s actor=%q reason=%q", loghash.ForLog(member.DID), req.Tier, actor, req.Reason)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"did":             member.DID,
		"warmingOverride": req.Tier,
	})
}

func (a *API) handleWarmingOverrideClear(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	req, ok := decodeWarmingOverrideBody(w, r)
	if !ok {
		return
	}
	member := a.resolveOverrideMember(w, r)
	if member == nil {
		return
	}

	if member.WarmingOverride == "" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"did":             member.DID,
			"warmingOverride": "",
			"note":            "no override was set",
		})
		return
	}

	if err := a.store.ClearMemberWarmingOverride(r.Context(), member.DID); err != nil {
		log.Printf("admin.warming_override: did=%s clear_error=%v", loghash.ForLog(member.DID), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	actor := "machine"
	actorSource := "bearer"
	if _, err := a.store.InsertMemberReviewNote(r.Context(), &relaystore.MemberReviewNote{
		MemberDID: member.DID,
		Action:    relaystore.ReviewActionWarmingOverrideCleared,
		Actor:     actor,
		Note:      fmt.Sprintf("warming override %q cleared: %s", member.WarmingOverride, req.Reason),
	}); err != nil {
		log.Printf("admin.warming_override: did=%s audit_error=%v (override cleared)", loghash.ForLog(member.DID), err)
		http.Error(w, "override cleared but audit write failed", http.StatusInternalServerError)
		return
	}
	if err := a.store.RecordOperatorAction(r.Context(), actor, actorSource, "warming_override.clear", member.DID, "override cleared: "+req.Reason); err != nil {
		log.Printf("admin.warming_override: did=%s action_audit_error=%v", loghash.ForLog(member.DID), err)
	}

	log.Printf("admin.warming_override: did=%s cleared (was %s) actor=%q reason=%q", loghash.ForLog(member.DID), member.WarmingOverride, actor, req.Reason)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"did":             member.DID,
		"warmingOverride": "",
	})
}
