// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

const flagStatusRelayOnly = "relay-only"

// flagCell is one flag's resolved state in one binary, as exposed by the
// JSON view. Nil in a row means that binary does not consume the flag,
// or (for web) has not reported.
type flagCell struct {
	Value   bool `json:"value"`
	Present bool `json:"present"` // was the env var set at all?
	// Reason is the base-resolution reason (STATIC/SPLIT/DEFAULT).
	Reason string `json:"reason,omitempty"`
	// Rollout is the targeting config (percent + pinned count) when the
	// flag is ramped; nil for a plain on/off gate. Compared across
	// binaries so a relay-vs-web rollout mismatch is flagged divergent.
	Rollout *featureflags.RolloutInfo `json:"rollout,omitempty"`
	// Override is true when a live runtime override is shaping this cell
	// rather than the env config.
	Override bool `json:"override,omitempty"`
}

// flagRow is one flag across both binaries (JSON view + test contract).
type flagRow struct {
	Key           string    `json:"key"`
	EnvVar        string    `json:"env_var"`
	Description   string    `json:"description"`
	Relay         *flagCell `json:"relay"`          // nil if relay doesn't consume
	RelayConsumes bool      `json:"relay_consumes"` // does cmd/relay read this flag?
	Web           *flagCell `json:"web"`            // nil if web doesn't consume OR hasn't reported
	WebConsumes   bool      `json:"web_consumes"`   // does cmd/web read this flag?
	WebReported   bool      `json:"web_reported"`   // has cmd/web reported a value for it?
	WebStale      bool      `json:"web_stale"`      // is the latest web report past staleness?
	WebVersion    string    `json:"web_version,omitempty"`
	WebAge        string    `json:"web_age,omitempty"`
	Status        string    `json:"status"` // ok|divergent|awaiting|stale|relay-only
}

// flagViewModel is the full viewer payload (JSON view + test contract).
type flagViewModel struct {
	Rows            []flagRow `json:"rows"`
	WebEverReported bool      `json:"web_ever_reported"` // has cmd/web reported at all?
	WebStale        bool      `json:"web_stale"`         // is that report stale?
	WebVersion      string    `json:"web_version,omitempty"`
	WebReportedAge  string    `json:"web_reported_age,omitempty"`
	DivergentCount  int       `json:"divergent_count"`
	AttentionCount  int       `json:"attention_count"` // divergent + awaiting + stale
	GeneratedAt     time.Time `json:"generated_at"`
}

func buildRelayFlagView(relaySnap []featureflags.Resolution) flagViewModel {
	byKey := make(map[string]featureflags.Resolution, len(relaySnap))
	for _, resolution := range relaySnap {
		byKey[resolution.Key] = resolution
	}

	view := flagViewModel{GeneratedAt: time.Now().UTC()}
	for _, definition := range featureflags.Registry {
		if !definition.ConsumedBy(featureflags.BinaryRelay) {
			continue
		}
		row := flagRow{
			Key:           definition.Key,
			EnvVar:        definition.EnvVar,
			Description:   definition.Description,
			RelayConsumes: true,
			Status:        flagStatusRelayOnly,
		}
		if resolution, ok := byKey[definition.Key]; ok {
			row.Relay = &flagCell{Value: resolution.Value, Present: resolution.Present, Reason: resolution.Reason, Rollout: resolution.Rollout, Override: resolution.Override}
		}
		view.Rows = append(view.Rows, row)
	}
	return view
}

// flagViewerHandler serves Relay's read-only JSON snapshot. Browser rendering
// belongs to the Operator application.
func relayFlagViewerHandler(relaySnap func() []featureflags.Resolution) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("format") != "json" {
			http.Error(w, "Open the Operator portal's /admin/flags for HTML controls. Relay's read-only snapshot is /admin/flags?format=json.", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(buildRelayFlagView(relaySnap()))
	})
}
