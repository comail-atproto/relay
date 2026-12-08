// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Sentinel admin mutations: CSRF-protected endpoints under /admin/sentinel/:
//
//   GET  /admin/sentinel/csrf-token            — issuance (safe; sets cookie)
//   POST /admin/sentinel/{did}/override        — persist threshold/allowlist
//   POST /admin/sentinel/{did}/escalate        — manual tier override + alert
//   POST /admin/sentinel/alerts/{id}/ack       — idempotent acknowledge
//   POST /admin/sentinel/{did}/unblock         — reverse Sentinel suspension
//
// All mutating routes wrap their handler in
// admincontrol.RequireDoubleSubmitToken so the X-Sentinel-CSRF header must
// match the HTTP-only cookie set by the issuance endpoint. Origin
// allowlisting on the admin mux is the perimeter; this is defense in
// depth.
//
// Rule evaluation consumes active allowlist and threshold-multiplier overrides.
// Member-state effects remain separately gated by enforcementEnabled.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/operator"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

// sentinelCSRFCookieName is the cookie key for the double-submit
// token. Distinct from any future admin-UI CSRF cookie so the
// programmatic API can't be confused with the htmx dashboard's
// origin-checked submissions.
const sentinelCSRFCookieName = "sentinel_csrf"

// sentinelCSRFHeaderName is the header callers echo the token back
// in. Documented in the operator handbook entry for the Sentinel
// admin API.
const sentinelCSRFHeaderName = "X-Sentinel-CSRF"

// sentinelCSRFTokenConfig is the shared config the issuance handler
// and the middleware both pin to. Secure=false because the admin mux
// terminates plain HTTP on the private network (HTTPS termination lives in
// front of the public listener, not this one). MaxAge of 12h keeps
// tokens long-lived enough for a session of admin work without
// forcing operators to refetch mid-task.
func sentinelCSRFTokenConfig() admincontrol.CSRFTokenConfig {
	return admincontrol.CSRFTokenConfig{
		CookieName: sentinelCSRFCookieName,
		HeaderName: sentinelCSRFHeaderName,
		Secure:     false,
		MaxAge:     12 * time.Hour,
	}
}

// sentinelCSRFTokenHandler backs GET /admin/sentinel/csrf-token. It
// issues a fresh token (or returns the existing one) and sets the
// HTTP-only cookie. Operators run this once at the start of a session;
// the response body carries the token they then plug into curl /
// scripts as X-Sentinel-CSRF.
func sentinelCSRFTokenHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tok, err := admincontrol.IssueToken(w, r, sentinelCSRFTokenConfig())
		if err != nil {
			log.Printf("sentinel.admin.csrf_issue_error: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, sentinelCSRFTokenResponse{
			Token:      tok,
			HeaderName: sentinelCSRFHeaderName,
			CookieName: sentinelCSRFCookieName,
		})
	})
}

type sentinelCSRFTokenResponse struct {
	Token      string `json:"token"`
	HeaderName string `json:"headerName"`
	CookieName string `json:"cookieName"`
}

// requireSentinelCSRF wraps a handler in the double-submit token
// middleware bound to the sentinel cookie/header pair. Centralized so
// every mutation site uses the exact same config.
func requireSentinelCSRF(h http.Handler) http.Handler {
	return admincontrol.RequireDoubleSubmitToken(sentinelCSRFTokenConfig())(h)
}

// requireSentinelMutationActor authenticates a destructive DID-targeted
// Sentinel route and returns the signed principal used for attribution.
// Client-supplied actor fields are never trusted. Moderate actions use the
// sibling helper below so operators can safely reverse false positives.
func requireSentinelMutationActor(w http.ResponseWriter, r *http.Request) (string, bool) {
	return requireSentinelActorFor(w, r, operator.ActionDestructive, "this action requires an authenticated admin role")
}

func requireSentinelModerateActor(w http.ResponseWriter, r *http.Request) (string, bool) {
	return requireSentinelActorFor(w, r, operator.ActionModerate, "this action requires an operator role")
}

func requireSentinelActorFor(w http.ResponseWriter, r *http.Request, action operator.Action, message string) (string, bool) {
	identity, hasIdentity := admincontrol.OperatorIdentityFrom(r.Context())
	role, validRole := operator.ParseRole(identity.Role)
	actor := identity.Actor()
	if !hasIdentity || !validRole || !role.Can(action) || actor == "unknown" {
		http.Error(w, "forbidden: "+message, http.StatusForbidden)
		return "", false
	}
	return actor, true
}

// extractSentinelDID parses /admin/sentinel/{did}/<action> and returns
// the DID + the action segment. Returns ("", "") when the path doesn't
// match (caller responds 404 / 400 as appropriate).
func extractSentinelDID(path, suffix string) (did, action string) {
	rest := strings.TrimPrefix(path, "/admin/sentinel/")
	if rest == path {
		return "", ""
	}
	if !strings.HasSuffix(rest, "/"+suffix) {
		return "", ""
	}
	did = strings.TrimSuffix(rest, "/"+suffix)
	if did == "" || strings.Contains(did, "/") {
		return "", ""
	}
	return did, suffix
}

// sentinelOverrideHandler backs POST /admin/sentinel/{did}/override.
// Persists one override row (append-only with superseded_at on prior
// active rows). Rule evaluation reads them via GetActiveSentinelOverrides.
func sentinelOverrideHandler(store *relaystore.Store, engine *sentinel.Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		actor, ok := requireSentinelMutationActor(w, r)
		if !ok {
			return
		}
		did, _ := extractSentinelDID(r.URL.Path, "override")
		if did == "" {
			http.Error(w, "invalid path: expected /admin/sentinel/{did}/override", http.StatusBadRequest)
			return
		}
		var body sentinelOverrideRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
			http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
			return
		}
		switch body.Type {
		case relaystore.SentinelOverrideAllowlist:
			// threshold_mult is ignored for allowlist — set to a sentinel
			// 1.0 so the row is well-formed.
			body.ThresholdMult = 1.0
		case relaystore.SentinelOverrideThresholdMult:
			if body.ThresholdMult <= 0 {
				http.Error(w, "threshold_mult must be > 0", http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "type must be 'allowlist' or 'threshold_mult'", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(body.Reason) == "" {
			http.Error(w, "reason is required", http.StatusBadRequest)
			return
		}
		// Keep accepting the legacy field for wire compatibility, but always
		// replace it with the authenticated principal before persisting.
		body.CreatedBy = actor
		var expires time.Time
		if body.ExpiresAt != "" {
			t, err := time.Parse(time.RFC3339, body.ExpiresAt)
			if err != nil {
				http.Error(w, "expiresAt must be RFC3339", http.StatusBadRequest)
				return
			}
			expires = t.UTC()
		}
		now := time.Now().UTC()
		o := &relaystore.SentinelOverride{
			MemberDID:     did,
			OverrideType:  body.Type,
			ThresholdMult: body.ThresholdMult,
			ExpiresAt:     expires,
		}
		id, err := store.InsertSentinelOverride(r.Context(), o, body.Reason, body.CreatedBy, now)
		if err != nil {
			log.Printf("sentinel.admin.override_insert_error: did=%s error=%v", did, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// Eagerly refresh the gauge so dashboards see the change within
		// one HTTP round-trip rather than waiting for the next tick.
		// Best-effort: log on failure but don't fail the request — the
		// override row is already persisted.
		if engine != nil {
			if err := sentinel.RefreshOverridesGauge(r.Context(), engineMetrics(engine), store, now); err != nil {
				log.Printf("sentinel.admin.overrides_gauge_refresh_error: %v", err)
			}
		}
		log.Printf("sentinel.admin.override_created: id=%d did=%s type=%s threshold_mult=%.2f reason=%q created_by_hash=%q",
			id, did, body.Type, body.ThresholdMult, body.Reason, loghash.ForLog(body.CreatedBy))
		writeJSON(w, http.StatusCreated, sentinelOverrideResponse{
			ID:            id,
			DID:           did,
			Type:          body.Type,
			ThresholdMult: body.ThresholdMult,
			Reason:        body.Reason,
			CreatedBy:     body.CreatedBy,
			CreatedAt:     now,
			ExpiresAt:     expires,
		})
	})
}

type sentinelOverrideRequest struct {
	Type          string  `json:"type"`
	ThresholdMult float64 `json:"thresholdMult"`
	Reason        string  `json:"reason"`
	CreatedBy     string  `json:"createdBy"`
	// ExpiresAt is RFC3339; empty disables expiry.
	ExpiresAt string `json:"expiresAt,omitempty"`
}

type sentinelOverrideResponse struct {
	ID            int64     `json:"id"`
	DID           string    `json:"did"`
	Type          string    `json:"type"`
	ThresholdMult float64   `json:"thresholdMult"`
	Reason        string    `json:"reason"`
	CreatedBy     string    `json:"createdBy"`
	CreatedAt     time.Time `json:"createdAt"`
	ExpiresAt     time.Time `json:"expiresAt,omitempty"`
}

// sentinelEscalateHandler backs POST /admin/sentinel/{did}/escalate.
// Sets the sender's tier directly (bypassing the rule engine) and
// writes a sentinel_alerts row with rule_name='manual:escalate' so
// the alerts UI surfaces the operator's action with the same shape
// as auto-fired rules.
//
// The profile is upserted if missing — an operator may need to
// pre-emptively escalate a sender that hasn't generated traffic yet.
func sentinelEscalateHandler(store *relaystore.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		actor, ok := requireSentinelMutationActor(w, r)
		if !ok {
			return
		}
		did, _ := extractSentinelDID(r.URL.Path, "escalate")
		if did == "" {
			http.Error(w, "invalid path: expected /admin/sentinel/{did}/escalate", http.StatusBadRequest)
			return
		}
		var body sentinelEscalateRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
			http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
			return
		}
		switch body.Tier {
		case sentinel.TierGreen, sentinel.TierYellow, sentinel.TierOrange, sentinel.TierRed:
		default:
			http.Error(w, "tier must be one of: green, yellow, orange, red", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(body.Reason) == "" {
			http.Error(w, "reason is required", http.StatusBadRequest)
			return
		}
		// Client attribution is retained only for backwards-compatible JSON
		// decoding; the signed identity is authoritative.
		body.ActedBy = actor
		// Ensure profile row exists. RecordSentinelSubmission with zero
		// recipients is the wrong tool (it bumps counters); we need a
		// pure upsert. Use a no-op recipient_attempt call — it returns
		// nil without writing when the recipient hash is empty, so
		// we'll bump via a dedicated existence query instead.
		now := time.Now().UTC()
		if _, err := store.GetSentinelProfile(r.Context(), did); err != nil {
			if !errors.Is(err, relaystore.ErrSentinelProfileNotFound) {
				log.Printf("sentinel.admin.escalate_profile_lookup_error: did=%s error=%v", did, err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			// Profile missing — seed it with a baseline submission of 0
			// recipients (the helper coerces to 1). This is the same
			// path the hot-path submission hook uses, just from an
			// operator-driven call site. Without this, UpdateSentinelTier
			// silently no-ops on an empty profile and the escalate row
			// would mismatch reality.
			if err := store.RecordSentinelSubmission(r.Context(), did, 0, "", now); err != nil {
				log.Printf("sentinel.admin.escalate_profile_seed_error: did=%s error=%v", did, err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		// Re-read so the response carries the prior tier.
		prior := sentinel.TierGreen
		if p, err := store.GetSentinelProfile(r.Context(), did); err == nil && p.Tier != "" {
			prior = p.Tier
		}
		if err := store.UpdateSentinelTier(r.Context(), did, body.Tier, 0, now); err != nil {
			log.Printf("sentinel.admin.escalate_tier_update_error: did=%s error=%v", did, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		alertID, err := store.InsertSentinelAlert(r.Context(), &relaystore.SentinelAlert{
			MemberDID:   did,
			AlertTier:   body.Tier,
			RuleName:    "manual:escalate",
			Summary:     "Operator escalated to " + body.Tier + ": " + body.Reason,
			ActionTaken: "manual_escalate by " + body.ActedBy,
			CreatedAt:   now,
		})
		if err != nil {
			log.Printf("sentinel.admin.escalate_alert_insert_error: did=%s error=%v", did, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Printf("sentinel.admin.escalate: did=%s from=%s to=%s acted_by_hash=%q alert_id=%d",
			did, prior, body.Tier, loghash.ForLog(body.ActedBy), alertID)
		writeJSON(w, http.StatusOK, sentinelEscalateResponse{
			DID:       did,
			PriorTier: prior,
			NewTier:   body.Tier,
			AlertID:   alertID,
			ActedAt:   now,
			ActedBy:   body.ActedBy,
		})
	})
}

type sentinelEscalateRequest struct {
	Tier    string `json:"tier"`
	Reason  string `json:"reason"`
	ActedBy string `json:"actedBy"`
}

type sentinelEscalateResponse struct {
	DID       string    `json:"did"`
	PriorTier string    `json:"priorTier"`
	NewTier   string    `json:"newTier"`
	AlertID   int64     `json:"alertId"`
	ActedAt   time.Time `json:"actedAt"`
	ActedBy   string    `json:"actedBy"`
}

// sentinelAlertAckHandler backs POST /admin/sentinel/alerts/{id}/ack.
// Idempotent: a repeat ack against an already-acked row returns 200
// with created=false and does NOT overwrite the first acker's
// identity or timestamp.
func sentinelAlertAckHandler(store *relaystore.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		identity, hasIdentity := admincontrol.OperatorIdentityFrom(r.Context())
		role, validRole := operator.ParseRole(identity.Role)
		if !hasIdentity || !validRole || !role.Can(operator.ActionModerate) {
			http.Error(w, "forbidden: this action requires an operator role", http.StatusForbidden)
			return
		}
		actor := identity.Actor()
		if actor == "unknown" {
			http.Error(w, "forbidden: authenticated operator identity required", http.StatusForbidden)
			return
		}
		// Path: /admin/sentinel/alerts/{id}/ack
		rest := strings.TrimPrefix(r.URL.Path, "/admin/sentinel/alerts/")
		if rest == r.URL.Path || !strings.HasSuffix(rest, "/ack") {
			http.Error(w, "invalid path: expected /admin/sentinel/alerts/{id}/ack", http.StatusBadRequest)
			return
		}
		idStr := strings.TrimSuffix(rest, "/ack")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		// Keep accepting a JSON object for API compatibility, but never trust
		// client-supplied attribution. The signed operator identity above is
		// the sole source of AcknowledgedBy on every acknowledgement path.
		var body map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
			http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		res, err := store.AckSentinelAlert(r.Context(), id, actor, now)
		if errors.Is(err, relaystore.ErrSentinelAlertNotFound) {
			http.Error(w, "alert not found", http.StatusNotFound)
			return
		}
		if err != nil {
			log.Printf("sentinel.admin.ack_error: id=%d error=%v", id, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Printf("sentinel.admin.ack: id=%d created=%v acked_by_hash=%q", id, res.Created, loghash.ForLog(res.Alert.AcknowledgedBy))
		writeJSON(w, http.StatusOK, sentinelAlertAckResponse{
			ID:             res.Alert.ID,
			Created:        res.Created,
			AcknowledgedBy: res.Alert.AcknowledgedBy,
			AcknowledgedAt: res.Alert.AcknowledgedAt,
		})
	})
}

type sentinelAlertAckResponse struct {
	ID             int64     `json:"id"`
	Created        bool      `json:"created"`
	AcknowledgedBy string    `json:"acknowledgedBy"`
	AcknowledgedAt time.Time `json:"acknowledgedAt"`
}

// engineMetrics is a thin accessor so RefreshOverridesGauge can be
// called from the admin handler without leaking the engine's private
// fields. Returns nil if the engine is nil or has no metrics wired.
func engineMetrics(e *sentinel.Engine) *sentinel.Metrics {
	if e == nil {
		return nil
	}
	return e.Metrics()
}

// sentinelUnblockHandler backs POST /admin/sentinel/{did}/unblock.
//
// This is the Sentinel-aware path for reversing an autonomous suspension.
// A successful release writes an immediately-superseded audit row and bumps
// the false-positive metric for the originating rule.
// Already-active members return 200 without an audit row or metric bump.
func sentinelUnblockHandler(store *relaystore.Store, engine *sentinel.Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		actor, ok := requireSentinelModerateActor(w, r)
		if !ok {
			return
		}
		did, _ := extractSentinelDID(r.URL.Path, "unblock")
		if did == "" {
			http.Error(w, "invalid path: expected /admin/sentinel/{did}/unblock", http.StatusBadRequest)
			return
		}
		var body sentinelUnblockRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
			http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
			return
		}
		body.ActedBy = actor

		priorState, priorReason, err := store.ReleaseSentinelMailHold(r.Context(), did)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "member not found", http.StatusNotFound)
			return
		}
		if err != nil {
			log.Printf("sentinel.admin.unblock: did=%s error=%v", did, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		now := time.Now().UTC()
		if priorState != relaystore.StatusSuspended {
			writeJSON(w, http.StatusOK, sentinelUnblockResponse{
				DID:        did,
				PriorState: priorState,
				ActedAt:    now,
				ActedBy:    body.ActedBy,
			})
			return
		}

		if priorReason == "" {
			http.Error(w,
				`{"error":"suspension is not sentinel-originated; use the existing operator unblock flow"}`,
				http.StatusConflict)
			return
		}

		auditID, err := store.InsertSentinelUnblockAudit(r.Context(), did, priorReason, body.ActedBy, now)
		if err != nil {
			// The hold is already cleared. Log the details for audit recovery.
			log.Printf("sentinel.admin.unblock.audit_error: did=%s prior=%q acted_by_hash=%q error=%v",
				did, priorReason, loghash.ForLog(body.ActedBy), err)
		}

		// Bump the false-positives metric labeled with the rule that
		// triggered the original suspension. The reason format is
		// "sentinel:red:<rule>"; strip the prefix to get just the rule.
		ruleLabel := strings.TrimPrefix(priorReason, sentinel.SentinelSuspendReasonPrefix)
		if ruleLabel == "" {
			ruleLabel = "unknown"
		}
		if engine != nil {
			if m := engineMetrics(engine); m != nil && m.FalsePositives != nil {
				m.FalsePositives.WithLabelValues(ruleLabel).Inc()
			}
		}

		log.Printf("sentinel.admin.unblock: did=%s prior_reason=%q rule=%s acted_by_hash=%q audit_id=%d",
			did, priorReason, ruleLabel, loghash.ForLog(body.ActedBy), auditID)
		writeJSON(w, http.StatusOK, sentinelUnblockResponse{
			DID:         did,
			PriorState:  relaystore.StatusSuspended,
			PriorReason: priorReason,
			Rule:        ruleLabel,
			AuditID:     auditID,
			ActedAt:     now,
			ActedBy:     body.ActedBy,
		})
	})
}

type sentinelUnblockRequest struct {
	ActedBy string `json:"actedBy"`
}

type sentinelUnblockResponse struct {
	DID         string    `json:"did"`
	PriorState  string    `json:"priorState"`
	PriorReason string    `json:"priorReason,omitempty"`
	Rule        string    `json:"rule,omitempty"`
	AuditID     int64     `json:"auditId,omitempty"`
	ActedAt     time.Time `json:"actedAt"`
	ActedBy     string    `json:"actedBy"`
}

// sentinelDIDMutationRouter dispatches /admin/sentinel/{did} traffic.
// GETs go to the inspection handler (profile lookup); POSTs whose
// trailing segment is /override, /escalate, or /unblock go to the
// matching mutation handler. Unknown POST action segments return 404
// so a typo doesn't silently fall through to a GET-only handler that
// would 405.
//
// The CSRF middleware is wrapped around this router (not the inner
// handlers) so the safe-method GET path stays unauthenticated for
// inspection clients that don't carry a token.
func sentinelDIDMutationRouter(store *relaystore.Store, engine *sentinel.Engine, inspect http.Handler) http.Handler {
	override := sentinelOverrideHandler(store, engine)
	escalate := sentinelEscalateHandler(store)
	unblock := sentinelUnblockHandler(store, engine)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			inspect.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/admin/sentinel/")
		switch {
		case strings.HasSuffix(rest, "/override"):
			override.ServeHTTP(w, r)
		case strings.HasSuffix(rest, "/escalate"):
			escalate.ServeHTTP(w, r)
		case strings.HasSuffix(rest, "/unblock"):
			unblock.ServeHTTP(w, r)
		default:
			http.Error(w, "not found: unknown mutation action", http.StatusNotFound)
		}
	})
}
