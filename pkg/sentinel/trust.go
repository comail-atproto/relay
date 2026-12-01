// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"math"
	"time"

	"github.com/comail-atproto/comail-relay/internal/trustsignal"
)

// GetTrustSignal returns a copy of the last completed evaluation for this sender.
// A cold, disabled, missing, or failed evaluation yields no evidence. Consumers
// must check EvaluatedAt: hook activity and HTTP reads never refresh it.
func (e *Engine) GetTrustSignal(ctx context.Context, did string) (*trustsignal.Signal, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !e.Enabled() {
		return nil, nil
	}
	e.trustMu.RLock()
	s, ok := e.trust[did]
	e.trustMu.RUnlock()
	if !ok {
		return nil, nil
	}
	return &s, nil
}

func (e *Engine) evaluatedTrust(ctx context.Context, did string, now time.Time) (trustsignal.Signal, error) {
	p, err := e.store.GetSentinelProfile(ctx, did)
	if err != nil {
		return trustsignal.Signal{}, err
	}
	count, err := e.store.CountSentinelAnomalies(ctx, did, now.Add(-trustsignal.HistoryWindow))
	if err != nil {
		return trustsignal.Signal{}, err
	}
	return trustsignal.Signal{
		Version: trustsignal.Version, Tier: p.Tier,
		Confidence:   math.Min(1, float64(p.CompletedWindows)/float64(e.cfg.MinWindowsForEmaRules)),
		AnomalyCount: count, EvaluatedAt: now,
	}, nil
}
