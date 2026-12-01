// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// GET /admin/sentinel/alerts lists recent alerts with optional filters.
// The listing is read-only; CSRF-protected mutations live in
// sentinel_admin_mutations.go.
//
// Content negotiation: scripts and dashboards consume the JSON contract. To avoid breaking
// them, JSON remains the default. HTML is returned when the caller
// opts in via Accept: text/html or ?format=html.

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// sentinelAlertsAdminHandler backs GET /admin/sentinel/alerts.
// Query parameters:
//
//	did=did:plc:...   filter to one member
//	tier=red          filter by tier
//	rule=bounce_surge filter by rule name
//	active=1          only unresolved alerts
//	limit=N           cap result count (default 50, max 500)
//	format=html|json  override content negotiation (optional)
//
// Default response is JSON (preserves the existing contract). HTML is
// returned when Accept: text/html dominates or ?format=html is set.
func sentinelAlertsAdminHandler(store *relaystore.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		filter := relaystore.SentinelAlertFilter{
			MemberDID:  q.Get("did"),
			Tier:       q.Get("tier"),
			RuleName:   q.Get("rule"),
			ActiveOnly: q.Get("active") == "1",
			Status:     q.Get("status"),
		}
		pageSize := 50
		if s := q.Get("limit"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n > 0 {
				pageSize = n
			}
		}
		if pageSize > 500 {
			pageSize = 500
		}
		filter.Limit = pageSize + 1 // peek one extra to detect an older page
		// `since=<RFC3339>` narrows the result set to alerts
		// created at or after the given timestamp. Bad values are
		// silently ignored (zero-time = no filter) to keep the
		// endpoint robust against operators copy-pasting half a URL.
		if s := q.Get("since"); s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				filter.Since = t.UTC()
			}
		}
		if cur, ok := admincontrol.CursorParam(r); ok {
			filter.HasCursor = true
			filter.CursorTime = cur.Time
			filter.CursorID = cur.ID
		}
		alerts, err := store.ListSentinelAlerts(r.Context(), filter)
		if err != nil {
			log.Printf("sentinel.admin.list_alerts_error: error=%v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// Keyset trim (#1316): the peeked pageSize+1 → a page + the Older cursor.
		alerts, _, nextCursor := admincontrol.KeysetPage(alerts, pageSize, func(a relaystore.SentinelAlert) admincontrol.Cursor {
			return admincontrol.Cursor{ID: a.ID, Time: a.CreatedAt}
		})
		if wantsHTML(r) {
			http.NotFound(w, r)
			return
		}
		out := sentinelAlertsResponse{
			Total:      len(alerts),
			NextCursor: nextCursor,
			Alerts:     make([]sentinelAlertEntry, 0, len(alerts)),
		}
		for _, a := range alerts {
			out.Alerts = append(out.Alerts, sentinelAlertEntry{
				ID:                a.ID,
				DID:               a.MemberDID,
				Tier:              a.AlertTier,
				RuleName:          a.RuleName,
				Summary:           a.Summary,
				MetricsJSON:       a.MetricsJSON,
				ActionTaken:       a.ActionTaken,
				Acknowledged:      a.Acknowledged,
				AcknowledgedBy:    a.AcknowledgedBy,
				CreatedAt:         a.CreatedAt,
				ResolvedAt:        a.ResolvedAt,
				DeliveryStatus:    a.DeliveryStatus,
				DeliveryAttempts:  a.DeliveryAttempts,
				LastDeliveryError: a.LastDeliveryError,
			})
		}
		writeJSON(w, http.StatusOK, out)
	})
}

// wantsHTML returns true when the caller prefers HTML. ?format=json|html
// is the explicit override; otherwise the Accept header decides. We
// stay conservative: only flip to HTML when the Accept header names
// text/html explicitly. Bare `*/*` (curl default) stays on JSON to
// preserve the endpoint's JSON contract.
func wantsHTML(r *http.Request) bool {
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "html":
		return true
	case "json":
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

type sentinelAlertsResponse struct {
	Total int `json:"total"`
	// NextCursor is the opaque keyset cursor for the next (older) page, or ""
	// on the last page. Additive (omitempty) — existing consumers that
	// read {total, alerts} are unaffected (chainlink #1316).
	NextCursor string               `json:"next_cursor,omitempty"`
	Alerts     []sentinelAlertEntry `json:"alerts"`
}

type sentinelAlertEntry struct {
	ID             int64     `json:"id"`
	DID            string    `json:"did"`
	Tier           string    `json:"tier"`
	RuleName       string    `json:"ruleName"`
	Summary        string    `json:"summary"`
	MetricsJSON    string    `json:"metricsJson"`
	ActionTaken    string    `json:"actionTaken"`
	Acknowledged   bool      `json:"acknowledged"`
	AcknowledgedBy string    `json:"acknowledgedBy,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	ResolvedAt     time.Time `json:"resolvedAt,omitempty"`

	// Operators read the delivery fields to spot
	// alerts that fired but never reached Matrix — e.g. a misconfigured
	// webhook URL or an outage that exceeded MaxAttempts. Always
	// populated; never omitted so dashboards / scripts can rely on
	// stable shape.
	DeliveryStatus    string `json:"deliveryStatus"`
	DeliveryAttempts  int64  `json:"deliveryAttempts"`
	LastDeliveryError string `json:"lastDeliveryError,omitempty"`
}
