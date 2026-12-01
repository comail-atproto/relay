// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/trustsignal"
)

func TestCleanSenderRequiresFreshSentinelEvidence(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, tier    string
		confidence    float64
		anomalies     int
		evaluated     time.Time
		present, want bool
	}{
		{"mature clean", "green", 1, 0, now, true, true},
		{"yellow", "yellow", 1, 1, now, true, false},
		{"orange", "orange", 1, 1, now, true, false},
		{"red", "red", 1, 1, now, true, false},
		{"learning", "green", 0.5, 0, now, true, false},
		{"anomaly history", "green", 1, 1, now, true, false},
		{"stale", "green", 1, 0, now.Add(-6 * time.Minute), true, false},
		{"future", "green", 1, 0, now.Add(time.Hour), true, false},
		{"missing", "green", 1, 0, now, false, false},
		{"unknown tier", "purple", 1, 0, now, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := map[string]any{"total": 200, "bounces": 0, "complaints": 0}
			if tc.present {
				wire["sentinel"] = map[string]any{"version": 1, "tier": tc.tier, "confidence": tc.confidence, "anomalyCount": tc.anomalies, "evaluatedAt": tc.evaluated}
			}
			raw, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			var rep SenderReputation
			if err := json.Unmarshal(raw, &rep); err != nil {
				t.Fatal(err)
			}
			if got := computeCleanSender(&rep, nil); got != tc.want {
				t.Fatalf("clean-sender = %v, want %v", got, tc.want)
			}
		})
	}
}

func cleanTrustSignal() *trustsignal.Signal {
	return &trustsignal.Signal{Version: 1, Tier: "green", Confidence: 1, EvaluatedAt: time.Now().UTC()}
}

func TestReputationReconciliationSkipsBusySubject(t *testing.T) {
	m, _ := testManager(t)
	did := "did:plc:abcdefghijklmnopqrstuvwx"
	unlock := m.lockDID(did)
	defer unlock()
	result := make(chan error, 1)
	go func() { result <- m.ReconcileReputation(context.Background(), did) }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("busy subject was not deferred")
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("periodic pass blocked on an attestation lock")
	}
}
