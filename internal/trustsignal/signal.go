// SPDX-License-Identifier: AGPL-3.0-or-later

// Package trustsignal defines the private Sentinel-to-labeler contract.
package trustsignal

import (
	"context"
	"math"
	"time"
)

const Version = 1
const MaxAge = 5 * time.Minute
const HistoryWindow = 30 * 24 * time.Hour

// Signal contains evaluated aggregates, never recipients, rule details, or message data.
// Confidence is the fraction of required active training windows, capped at one.
// AnomalyCount includes resolved and unresolved alerts in HistoryWindow.
type Signal struct {
	Version      int       `json:"version"`
	Tier         string    `json:"tier"`
	Confidence   float64   `json:"confidence"`
	AnomalyCount int64     `json:"anomalyCount"`
	EvaluatedAt  time.Time `json:"evaluatedAt"`
}

type Provider interface {
	GetTrustSignal(context.Context, string) (*Signal, error)
}

// Effect is a bounded reputation decision. The public label vocabulary exposes
// only a positive endorsement; both negative effects withhold clean-sender.
// No numeric score or private tier is published in AT Protocol labels.
func (s *Signal) Effect(now time.Time) string {
	if s == nil {
		return "unavailable"
	}
	if s.Version != Version || math.IsNaN(s.Confidence) || math.IsInf(s.Confidence, 0) || s.Confidence < 0 || s.Confidence > 1 || s.AnomalyCount < 0 || s.EvaluatedAt.IsZero() || s.EvaluatedAt.After(now.Add(time.Minute)) {
		return "invalid"
	}
	if now.Sub(s.EvaluatedAt) > MaxAge {
		return "stale"
	}
	switch s.Tier {
	case "yellow":
		return "soft_negative"
	case "orange", "red":
		return "hard_negative"
	case "green":
		if s.Confidence < 1 {
			return "learning"
		}
		if s.AnomalyCount > 0 {
			return "history"
		}
		return "positive"
	default:
		return "invalid"
	}
}
