// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Relay-side wiring for the Sentinel autonomous sender anomaly monitor.
// Constructs the engine from config, builds its metric surface, and exposes
// the relay-local builder so main.go can pass the engine to downstream
// subsystems.
//
// See admin/atmosphere-mail/decisions/2026-05-19-sentinel-abuse-detection.md

import (
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"

	"github.com/prometheus/client_golang/prometheus"
)

// buildSentinelEngine constructs the engine + metrics from the relay
// config. Returns nil when Sentinel is disabled — call sites guard on
// nil so a disabled engine costs zero on the hot path.
//
// reviewBaseURL is the admin-portal base URL (e.g. cfg.AdminBaseURL)
// used to build /ui/member/{did} deep links in sentinel webhook payloads.
// Empty disables link generation without affecting alert delivery.
func buildSentinelEngine(scfg SentinelConfig, store *relaystore.Store, reg prometheus.Registerer, reviewBaseURL, alertNtfyURL, alertNtfyToken string) *sentinel.Engine {
	enabled := true
	if scfg.Enabled != nil {
		enabled = *scfg.Enabled
	}
	if !enabled {
		return nil
	}
	cfg := sentinel.Config{
		Enabled:                  true,
		TickInterval:             time.Duration(scfg.TickIntervalSeconds) * time.Second,
		TickBudget:               time.Duration(scfg.TickBudgetSeconds) * time.Second,
		WindowDuration:           time.Duration(scfg.WindowDurationSeconds) * time.Second,
		EMAAlphaSlow:             scfg.EMAAlphaSlow,
		EMAAlphaFast:             scfg.EMAAlphaFast,
		Thresholds:               thresholdsFromConfig(scfg.Thresholds),
		MinSendsForDetection:     scfg.MinSendsForDetection,
		MinWindowsForEmaRules:    scfg.MinWindowsForEmaRules,
		AlertDedupWindow:         time.Duration(scfg.AlertDedupHours) * time.Hour,
		YellowAutoResolveWindows: scfg.YellowAutoResolveWindows,
		OrangeAutoResolveWindows: scfg.OrangeAutoResolveWindows,
		ListWashingLookback:      time.Duration(scfg.ListWashingLookbackHours) * time.Hour,
		ListWashingMinUnique:     scfg.ListWashingMinUnique,
		AlertWebhookURL:          scfg.AlertWebhookURL,
		AlertMentionUser:         scfg.AlertMentionUser,
		AlertNtfyURL:             alertNtfyURL,
		AlertNtfyToken:           alertNtfyToken,
		AlertMaxAttempts:         scfg.AlertMaxAttempts,
		ReviewBaseURL:            reviewBaseURL,
		EnforcementEnabled:       sentinelEnforcementEnabled(scfg),
	}
	return sentinel.New(store, cfg, sentinel.NewMetrics(reg))
}

// sentinelEnforcementEnabled resolves the relay-config tristate
// EnforcementEnabled (nil/true/false) into the bool the sentinel engine
// expects. nil → false: alert-only mode is the safe default, callers
// must opt in explicitly. BounceProcessor additionally checks whether the
// engine is actually available before handing off enforcement.
func sentinelEnforcementEnabled(scfg SentinelConfig) bool {
	return scfg.EnforcementEnabled != nil && *scfg.EnforcementEnabled
}

// thresholdsFromConfig translates the JSON-friendly config block into
// the sentinel.Thresholds value. Zero fields fall through to defaults
// via sentinel.Config.withDefaults — the zero-value Thresholds struct
// is treated as "use defaults".
func thresholdsFromConfig(t SentinelThresholdsConfig) sentinel.Thresholds {
	out := sentinel.Thresholds{
		VolumeSpikeYellow:          t.VolumeSpikeYellow,
		VolumeSpikeOrange:          t.VolumeSpikeOrange,
		VolumeSpikeRed:             t.VolumeSpikeRed,
		BounceRateAbsoluteRed:      t.BounceRateAbsoluteRed,
		ComplaintRateAbsoluteRed:   t.ComplaintRateAbsoluteRed,
		ContentDupeRatioYellow:     t.ContentDupeRatioYellow,
		ContentDupeRatioOrange:     t.ContentDupeRatioOrange,
		ContentDupeRatioRed:        t.ContentDupeRatioRed,
		RecipientEntropyDropYellow: t.RecipientEntropyDropYellow,
		RecipientEntropyDropOrange: t.RecipientEntropyDropOrange,
		OffHoursMultiplierYellow:   t.OffHoursMultiplierYellow,
		OffHoursMultiplierOrange:   t.OffHoursMultiplierOrange,
		OffHoursMultiplierRed:      t.OffHoursMultiplierRed,
		ListWashingYellow:          t.ListWashingYellow,
		ListWashingOrange:          t.ListWashingOrange,
		ListWashingRed:             t.ListWashingRed,
		TransactionalBypassYellow:  t.TransactionalBypassYellow,
		TransactionalBypassOrange:  t.TransactionalBypassOrange,
		TransactionalBypassRed:     t.TransactionalBypassRed,
	}
	return out
}
