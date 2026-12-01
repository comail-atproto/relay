// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"math"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func approx(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s: got %v, want %v (tolerance %v)", name, got, want, tol)
	}
}

func TestEMAFirstObservationSeedsBaseline(t *testing.T) {
	// With prior=0 (the table default) and alpha=0.3, the first
	// observation produces alpha*observation. That's the seed baseline
	// the rotation pass intentionally relies on — without this the EMA
	// would stay pinned at zero until many windows had passed.
	got := ema(0.3, 0, 100.0)
	approx(t, "first observation", got, 30.0, 1e-9)
}

func TestEMASmoothing(t *testing.T) {
	prior := 50.0
	obs := 100.0
	approx(t, "alpha=0.1 (slow)", ema(0.1, prior, obs), 55.0, 1e-9)
	approx(t, "alpha=0.3 (fast)", ema(0.3, prior, obs), 65.0, 1e-9)
}

func TestUpdateEMAsAppliesCorrectAlphaPerAxis(t *testing.T) {
	// HourlyVolume and entropy axes use the slow alpha; bounce and
	// complaint rates use the fast alpha. Spec calls this out.
	prior := emaSet{
		HourlyVolume:     50.0,
		BounceRate:       0.05,
		ComplaintRate:    0.001,
		RecipientEntropy: 1.5,
		SendHourEntropy:  2.0,
	}
	obs := windowObservation{
		HourlyVolume:     100.0,
		BounceRate:       0.10,
		ComplaintRate:    0.005,
		RecipientEntropy: 1.0,
		SendHourEntropy:  1.5,
	}
	got := updateEMAs(prior, obs, 0.1, 0.3)
	approx(t, "HourlyVolume (slow)", got.HourlyVolume, 0.1*100+0.9*50, 1e-9)
	approx(t, "BounceRate (fast)", got.BounceRate, 0.3*0.10+0.7*0.05, 1e-9)
	approx(t, "ComplaintRate (fast)", got.ComplaintRate, 0.3*0.005+0.7*0.001, 1e-9)
	approx(t, "RecipientEntropy (slow)", got.RecipientEntropy, 0.1*1.0+0.9*1.5, 1e-9)
	approx(t, "SendHourEntropy (slow)", got.SendHourEntropy, 0.1*1.5+0.9*2.0, 1e-9)
}

func TestObserveWindowZeroSendsLeavesRatesAtZero(t *testing.T) {
	// A profile that exists but had no sends in the window must not
	// blow up the rate calculations (division by zero) — the
	// observation must come out as zeros across the board.
	p := relaystore.SentinelProfile{
		WindowSends:      0,
		WindowBounces:    0,
		WindowComplaints: 0,
	}
	obs := observeWindow(p)
	if obs.HourlyVolume != 0 || obs.BounceRate != 0 || obs.ComplaintRate != 0 {
		t.Errorf("expected zero observation for empty window, got %+v", obs)
	}
}

func TestObserveWindowRatesMatchCountersRatio(t *testing.T) {
	p := relaystore.SentinelProfile{
		WindowSends:      100,
		WindowBounces:    7,
		WindowComplaints: 1,
	}
	obs := observeWindow(p)
	approx(t, "HourlyVolume", obs.HourlyVolume, 100.0, 1e-9)
	approx(t, "BounceRate", obs.BounceRate, 0.07, 1e-9)
	approx(t, "ComplaintRate", obs.ComplaintRate, 0.01, 1e-9)
}
