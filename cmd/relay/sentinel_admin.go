// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Sentinel read-only profile and engine-status endpoint. Mutations are routed
// separately through sentinelDIDMutationRouter in sentinel_admin_mutations.go.

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

// sentinelAdminHandler returns the http.Handler that backs
// /admin/sentinel/{did}. Mounted on the relay's Tailscale-only admin
// mux. GET returns the profile or 404; this handler never mutates state.
func sentinelAdminHandler(store *relaystore.Store, engine *sentinel.Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Path: /admin/sentinel/{did}. Empty DID returns the index
		// response so operators can confirm the engine is enabled
		// before drilling into a specific sender. Tolerates both
		// /admin/sentinel and /admin/sentinel/ as the index.
		path := strings.TrimPrefix(r.URL.Path, "/admin/sentinel")
		did := strings.Trim(path, "/")
		if did == "" {
			writeJSON(w, http.StatusOK, sentinelIndexResponse{
				Enabled: engine.Enabled(),
			})
			return
		}
		p, err := store.GetSentinelProfile(r.Context(), did)
		if errors.Is(err, relaystore.ErrSentinelProfileNotFound) {
			writeJSON(w, http.StatusNotFound, sentinelErrorResponse{
				Error: "no Sentinel profile for this DID — sender has not generated any tracked events yet",
				DID:   did,
			})
			return
		}
		if err != nil {
			log.Printf("sentinel.admin.get_profile_error: did=%s error=%v", did, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, sentinelProfileResponse{
			DID:                      p.MemberDID,
			Tier:                     p.Tier,
			TierChangedAt:            p.TierChangedAt,
			CompletedWindows:         p.CompletedWindows,
			CleanWindows:             p.CleanWindows,
			EMAHourlyVolume:          p.EMAHourlyVolume,
			EMABounceRate:            p.EMABounceRate,
			EMAComplaintRate:         p.EMAComplaintRate,
			EMARecipientEntropy:      p.EMARecipientEntropy,
			EMASendHourEntropy:       p.EMASendHourEntropy,
			WindowStart:              p.WindowStart,
			WindowSends:              p.WindowSends,
			WindowBounces:            p.WindowBounces,
			WindowComplaints:         p.WindowComplaints,
			WindowUniqueFingerprints: p.WindowUniqueFingerprints,
			WindowTotalFingerprints:  p.WindowTotalFingerprints,
			FirstSeen:                p.FirstSeen,
			LastSeen:                 p.LastSeen,
			UpdatedAt:                p.UpdatedAt,
		})
	})
}

type sentinelIndexResponse struct {
	Enabled bool `json:"enabled"`
}

type sentinelErrorResponse struct {
	Error string `json:"error"`
	DID   string `json:"did,omitempty"`
}

type sentinelProfileResponse struct {
	DID                      string    `json:"did"`
	Tier                     string    `json:"tier"`
	TierChangedAt            time.Time `json:"tierChangedAt,omitempty"`
	CompletedWindows         int64     `json:"completedWindows"`
	CleanWindows             int64     `json:"cleanWindows"`
	EMAHourlyVolume          float64   `json:"emaHourlyVolume"`
	EMABounceRate            float64   `json:"emaBounceRate"`
	EMAComplaintRate         float64   `json:"emaComplaintRate"`
	EMARecipientEntropy      float64   `json:"emaRecipientEntropy"`
	EMASendHourEntropy       float64   `json:"emaSendHourEntropy"`
	WindowStart              time.Time `json:"windowStart"`
	WindowSends              int64     `json:"windowSends"`
	WindowBounces            int64     `json:"windowBounces"`
	WindowComplaints         int64     `json:"windowComplaints"`
	WindowUniqueFingerprints int64     `json:"windowUniqueFingerprints"`
	WindowTotalFingerprints  int64     `json:"windowTotalFingerprints"`
	FirstSeen                time.Time `json:"firstSeen"`
	LastSeen                 time.Time `json:"lastSeen"`
	UpdatedAt                time.Time `json:"updatedAt"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
