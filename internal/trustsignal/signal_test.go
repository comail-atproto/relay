// SPDX-License-Identifier: AGPL-3.0-or-later

package trustsignal

import (
	"math"
	"testing"
	"time"
)

func TestSignalValidation(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name   string
		change func(*Signal)
		want   string
	}{
		{"version", func(s *Signal) { s.Version++ }, "invalid"},
		{"NaN", func(s *Signal) { s.Confidence = math.NaN() }, "invalid"},
		{"infinity", func(s *Signal) { s.Confidence = math.Inf(1) }, "invalid"},
		{"negative confidence", func(s *Signal) { s.Confidence = -1 }, "invalid"},
		{"excess confidence", func(s *Signal) { s.Confidence = 2 }, "invalid"},
		{"negative anomalies", func(s *Signal) { s.AnomalyCount = -1 }, "invalid"},
		{"no evaluation", func(s *Signal) { s.EvaluatedAt = time.Time{} }, "invalid"},
		{"too old", func(s *Signal) { s.EvaluatedAt = now.Add(-MaxAge - time.Nanosecond) }, "stale"},
		{"fresh boundary", func(s *Signal) { s.EvaluatedAt = now.Add(-MaxAge) }, "positive"},
		{"clock skew", func(s *Signal) { s.EvaluatedAt = now.Add(30 * time.Second) }, "positive"},
		{"unknown tier", func(s *Signal) { s.Tier = "unknown" }, "invalid"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signal{Version: Version, Tier: "green", Confidence: 1, EvaluatedAt: now}
			tt.change(s)
			if got := s.Effect(now); got != tt.want {
				t.Fatalf("effect=%s want %s", got, tt.want)
			}
		})
	}
}
