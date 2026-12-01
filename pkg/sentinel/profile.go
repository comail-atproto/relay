// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import "github.com/comail-atproto/comail-relay/pkg/relaystore"

// emaSet groups the five EMA values the engine maintains per profile.
// Keeping them in a struct lets the rotation pass read/update them as
// one unit and keeps the call site in rotate() readable.
type emaSet struct {
	HourlyVolume     float64
	BounceRate       float64
	ComplaintRate    float64
	RecipientEntropy float64
	SendHourEntropy  float64
}

// windowObservation is the just-completed window's raw values mapped to
// the same axes as the EMAs. EMA = alpha*observation + (1-alpha)*prior.
type windowObservation struct {
	HourlyVolume     float64 // window_sends (one full window worth)
	BounceRate       float64 // bounces / sends (0 when sends == 0)
	ComplaintRate    float64 // complaints / sends (0 when sends == 0)
	RecipientEntropy float64 // populated by rotate after its distribution query
	SendHourEntropy  float64 // populated by rotate after its baseline query
}

// currentEMAs lifts the stored EMA values off a profile row.
func currentEMAs(p relaystore.SentinelProfile) emaSet {
	return emaSet{
		HourlyVolume:     p.EMAHourlyVolume,
		BounceRate:       p.EMABounceRate,
		ComplaintRate:    p.EMAComplaintRate,
		RecipientEntropy: p.EMARecipientEntropy,
		SendHourEntropy:  p.EMASendHourEntropy,
	}
}

// observeWindow translates the window_* counters on a profile into the
// observation that the rotation step folds into the EMAs.
func observeWindow(p relaystore.SentinelProfile) windowObservation {
	o := windowObservation{
		HourlyVolume: float64(p.WindowSends),
	}
	if p.WindowSends > 0 {
		o.BounceRate = float64(p.WindowBounces) / float64(p.WindowSends)
		o.ComplaintRate = float64(p.WindowComplaints) / float64(p.WindowSends)
	}
	// RecipientEntropy and SendHourEntropy require store queries. rotate
	// fills them on the returned observation before updating the EMAs.
	return o
}

// updateEMAs returns the post-window EMAs given the prior values, the
// new observation, and the slow/fast alpha factors. The decision doc
// pairs each axis with a specific alpha:
//
//   - HourlyVolume:     slow (smooth baseline used by volume_spike)
//   - BounceRate:       fast (abuse must move the needle quickly)
//   - ComplaintRate:    fast (same)
//   - RecipientEntropy: slow
//   - SendHourEntropy:  slow
//
// Before the first completed window with sends, the prior EMA is the
// table default (0). The standard formula seeds it at alpha*observation.
// Relative rules stay disabled until 48 active windows have allowed the
// learned baseline to converge.
func updateEMAs(prior emaSet, obs windowObservation, alphaSlow, alphaFast float64) emaSet {
	return emaSet{
		HourlyVolume:     ema(alphaSlow, prior.HourlyVolume, obs.HourlyVolume),
		BounceRate:       ema(alphaFast, prior.BounceRate, obs.BounceRate),
		ComplaintRate:    ema(alphaFast, prior.ComplaintRate, obs.ComplaintRate),
		RecipientEntropy: ema(alphaSlow, prior.RecipientEntropy, obs.RecipientEntropy),
		SendHourEntropy:  ema(alphaSlow, prior.SendHourEntropy, obs.SendHourEntropy),
	}
}

// ema applies the standard exponential moving average formula.
// alpha closer to 1 weights the new observation more heavily; closer
// to 0 keeps the prior. Caller MUST pass 0 < alpha <= 1.
func ema(alpha, prior, observation float64) float64 {
	return alpha*observation + (1.0-alpha)*prior
}
