// SPDX-License-Identifier: AGPL-3.0-or-later

// Command eu-warmer sends one paced, DKIM-signed message per invocation from an
// exact operator-approved domain to an operator inbox. A systemd timer invokes
// it on atmos-relay-eu; persisted state limits daily volume and send frequency.
// Disabled and missing-key paths make no network connections. Dry runs sign
// and log a message without delivering it or advancing pacing state.
package main

import (
	"bytes"
	"context"
	"flag"
	"log"
	"os"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func main() {
	resume := flag.Bool("resume", false, "resume a repaired warmer without erasing pacing history")
	flag.Parse()
	if *resume {
		os.Exit(resumeWarmer(os.Getenv, time.Now().UTC()))
	}
	os.Exit(run(os.Getenv, time.Now().UTC()))
}

// run returns zero for safe no-ops, accepted delivery, and limited deferrals.
// History errors, unresolved attempts, and delivery pauses return nonzero.
func run(getenv func(string) string, now time.Time) int {
	return runWithDelivery(getenv, now, relay.DeliverWarmup)
}

func runWithDelivery(getenv func(string) string, now time.Time, deliver func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult) int {
	cfg := LoadConfig(getenv)

	// Sending is disabled by default, before any network connection.
	if !cfg.Enabled {
		log.Printf("eu-warmer: disabled (EUWARM_ENABLED not set) — sending nothing")
		return 0
	}

	if err := cfg.Validate(); err != nil {
		log.Printf("eu-warmer: config incomplete — sending nothing: %v", err)
		return 2
	}

	if cfg.RecipientOverride {
		log.Printf("eu-warmer.recipients: EUWARM_RECIPIENTS overrides EUWARM_RECIPIENT (%d address(es) in rotation)",
			len(cfg.Recipients))
	}

	// A missing or empty key is a no-op while provisioning the SOPS secret.
	// Never send unsigned, even when the operator has enabled the warmer.
	if !keyFileExists(cfg.DKIMKeyFile) {
		log.Printf("eu-warmer: DKIM key file %q absent/empty — sending nothing (seed the sops secret to arm)", cfg.DKIMKeyFile)
		return 0
	}
	der, err := loadDKIMKeyPKCS8(cfg.DKIMKeyFile)
	if err == errEmptyKey {
		log.Printf("eu-warmer: DKIM key file empty — sending nothing")
		return 0
	}
	if err != nil {
		log.Printf("eu-warmer: DKIM key load failed — sending nothing: %v", err)
		return 3
	}
	signer, err := relay.WarmupSignerFromPKCS8(der, cfg.DKIMDomain, cfg.DKIMSelector)
	if err != nil {
		log.Printf("eu-warmer: DKIM signer init failed — sending nothing: %v", err)
		return 3
	}

	state, lock, _, err := openLedger(cfg.StateDir, cfg.DryRun)
	if err != nil {
		log.Printf("eu-warmer.state_error: level=error %v", err)
		return 5
	}
	if lock != nil {
		defer lock.Close()
	}
	if state.Pending || state.PauseReason != "" {
		log.Printf("eu-warmer.paused: level=error previous delivery is unresolved or paused; inspect history and repair the cause before --resume")
		return 6
	}
	start := rampStart(state, cfg.StartDate, now)
	dec := evaluate(state, start, cfg.MinInterval, now)
	if !dec.Send {
		log.Printf("eu-warmer: not eligible — %s; next eligible ~%s; sending nothing",
			dec.Reason, dec.NextEligib.Format(time.RFC3339))
		return 0
	}

	n := state.TotalSent + 1
	// The persisted send counter drives recipient and content rotation.
	recipient, rotationIdx := recipientFor(cfg.Recipients, n)
	msg := renderMessage(n, now)
	raw, err := buildMessage(cfg, msg, now, recipient)
	if err != nil {
		log.Printf("eu-warmer: message build failed — sending nothing: %v", err)
		return 4
	}
	signed, err := signMessage(signer, raw)
	if err != nil {
		log.Printf("eu-warmer: DKIM sign failed — sending nothing: %v", err)
		return 4
	}

	// Log before delivery so failed or stalled attempts remain observable.
	log.Printf("eu-warmer.attempt: seq=%d egress_ip=%s from=%s to=%s recipients=%d rotation_idx=%d selector=%s domain=%s subject=%q dry_run=%t day=%d sent_today=%d max_today=%d min_interval=%s", // pii-ok: from is the warming sender, to is the operator's own warming recipient — not member PII
		n, orUnknown(cfg.EgressIP), cfg.From, recipient, len(cfg.Recipients), rotationIdx, cfg.DKIMSelector, cfg.DKIMDomain,
		msg.Subject, cfg.DryRun, daysSince(start, now), dec.SentToday, dec.MaxToday, cfg.MinInterval)

	if cfg.DryRun {
		log.Printf("eu-warmer.dry_run: signed %d bytes, NOT delivering (EUWARM_DRY_RUN set)", len(signed))
		return 0
	}

	state = recordSend(state, now)
	state.RampStartUnix = start.Unix()
	state.Pending = true
	if err := saveLockedState(cfg.StateDir, state, lock); err != nil {
		log.Printf("eu-warmer.state_error: level=error cannot reserve delivery: %v", err)
		return 5
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := deliver(ctx, cfg.From, cfg.EHLO, recipient, signed)
	state.Pending = false
	code := 0
	switch res.Status {
	case "sent":
		state.LastSuccessUnix = now.Unix()
		state.ConsecutiveDeferrals = 0
	case "deferred":
		state.ConsecutiveDeferrals++
		if state.ConsecutiveDeferrals >= 3 {
			state.PauseReason = "repeated_deferrals"
			code = 6
		}
	case "bounced", relay.DeliveryStatusProviderBlocked, relay.DeliveryStatusProviderHeld, relay.DeliveryStatusUndeliverable:
		state.PauseReason = res.Status
		code = 6
	default:
		state.PauseReason = "unknown_delivery_status"
		code = 6
	}
	if err := saveState(cfg.StateDir, state); err != nil {
		log.Printf("eu-warmer.state_error: level=error cannot record delivery result; reserved attempt remains unresolved: %v", err)
		return 5
	}
	log.Printf("eu-warmer.result: status=%s smtp_code=%d total_attempts=%d attempts_today=%d deferrals=%d error=%q", res.Status, res.SMTPCode, state.TotalSent, state.SentToday, state.ConsecutiveDeferrals, res.Error)
	if code != 0 {
		log.Printf("eu-warmer.paused: level=error reason=%s; repair the cause before --resume", state.PauseReason)
	}
	return code
}

func resumeWarmer(getenv func(string) string, now time.Time) int {
	cfg := LoadConfig(getenv)
	state, lock, exists, err := openLedger(cfg.StateDir, cfg.DryRun)
	if err != nil {
		log.Printf("eu-warmer.state_error: level=error %v", err)
		return 5
	}
	if lock != nil {
		defer lock.Close()
	}
	if cfg.DryRun {
		log.Printf("eu-warmer.dry_run: resume requested; history unchanged")
		return 0
	}
	if !exists {
		if err := saveLockedState(cfg.StateDir, state, lock); err != nil {
			log.Printf("eu-warmer.state_error: level=error cannot initialize history: %v", err)
			return 5
		}
		log.Printf("eu-warmer: initialized empty history; sending nothing")
		return 0
	}
	if !state.Pending && state.PauseReason == "" {
		log.Printf("eu-warmer: already unpaused; history unchanged")
		return 0
	}
	state.Pending = false
	state.PauseReason = ""
	state.ConsecutiveDeferrals = 0
	state.RampStartUnix = now.UTC().Truncate(24 * time.Hour).Unix()
	if err := saveState(cfg.StateDir, state); err != nil {
		log.Printf("eu-warmer.state_error: level=error %v", err)
		return 5
	}
	log.Printf("eu-warmer.resumed: pacing history retained; conservative ramp restarted")
	return 0
}

func signMessage(signer *relay.WarmupSigner, raw []byte) ([]byte, error) {
	return signer.Sign(bytes.NewReader(raw))
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
