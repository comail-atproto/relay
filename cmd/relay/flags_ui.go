// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The browser form posts to /admin/flags/ui/override. The cookie-authenticated
// route checks an allowed Origin or Referer and the HTMX request header.
// The separate /admin/flags/override API requires bearer authentication.
//
// Both routes use the same persistence helpers, flag validation, audit write,
// and atomic file replacement. Environment boolean settings take precedence.
// Successful browser writes return the updated flags fragment for HTMX.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

// uiOverrideTTLOptions lists the browser's accepted lifetimes. The default
// persists until cleared. The finite choices are 24h, 7d and 30d. Other values
// return HTTP 400. The bearer API has its own lifetime cap.
var uiOverrideTTLOptions = map[string]time.Duration{
	"until-cleared": 0, // zero => no expiry (the default)
	"24h":           24 * time.Hour,
	"7d":            7 * 24 * time.Hour,
	"30d":           30 * 24 * time.Hour,
}

// parseUIOverrideTTL resolves a raw ttl form value into a (duration, label,
// error) triple. An empty raw value (no selection) returns the persistent
// default: zero duration with label "until-cleared". Any value not in
// uiOverrideTTLOptions returns an error.
func parseUIOverrideTTL(raw string) (time.Duration, string, error) {
	if raw == "" {
		return 0, "until-cleared", nil
	}
	d, ok := uiOverrideTTLOptions[raw]
	if !ok {
		return 0, "", fmt.Errorf("ttl %q is not an allowed option (until-cleared, 24h, 7d, 30d)", raw)
	}
	return d, raw, nil
}

// expiresAtFromTTL converts a (duration, label) from parseUIOverrideTTL to an
// ExpiresAt time. A duration of zero (until-cleared) returns the zero Time.
func expiresAtFromTTL(d time.Duration) time.Time {
	if d == 0 {
		return time.Time{}
	}
	return time.Now().UTC().Add(d)
}

// parseDIDList splits a comma- or whitespace-separated DID allowlist into a
// trimmed, de-duplicated, order-preserving slice. Empty fields are dropped.
func parseDIDList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

// envPinned reports whether key's relay resolution comes from an explicit
// env var (Present), which wins over any override — so a live flip is a no-op.
func envPinned(snap []featureflags.Resolution, key string) bool {
	for _, r := range snap {
		if r.Key == key {
			return r.Present
		}
	}
	return false
}

// resolvedFlagTargeting returns the effective member audience and rollout for
// key from the relay snapshot. Copies are returned so a request cannot mutate
// provider-owned slices or pointers.
func resolvedFlagTargeting(snap []featureflags.Resolution, key string) ([]string, *int) {
	for _, r := range snap {
		if r.Key != key || r.Rollout == nil {
			continue
		}
		dids := append([]string(nil), r.Rollout.AllowlistDIDs...)
		pct := r.Rollout.Percent
		if pct == 0 {
			return dids, nil
		}
		return dids, &pct
	}
	return nil, nil
}

func applyFlagOverride(overridesPath, auditPath string, relaySnap func() []featureflags.Resolution, limiter *overrideWriteLimiter, input appcontrol.FlagOverrideRequest, actor string) appcontrol.FlagMutationResult {
	key := input.Key
	action := input.Action
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "a reason is required"}
	}
	// Only registered Dynamic flags are flippable. This is also enforced
	// downstream by ValidateOverride/WriteOverrideFile (oauth_encryption
	// is unreachable); checking here gives a clean 400 for clear too.
	if !relayFlagKey(key) || !featureflags.IsDynamic(key) {
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "flag is not overridable"}
	}
	relayResolution := relaySnap()
	// Enforce env-pinned server-side, not just by disabling the buttons:
	// a set on an env-pinned flag would be a no-op (env wins) that
	// silently activates if the env var is later unset within the TTL.
	// Reject it. Clearing is still allowed (cleanup is harmless).
	if action != "clear" && envPinned(relayResolution, key) {
		return appcontrol.FlagMutationResult{Status: http.StatusConflict, Message: "flag is env-pinned (ATMOS_FEATURE_* is set); unset the env var to control it live"}
	}
	if featureflags.IsDIDOnly(key) && (action == "on" || action == "rollout") {
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "flag requires explicit DID targeting; global enablement is not allowed"}
	}

	// Parse TTL before building the operation so an invalid value returns
	// a clean 400 before any write — and without burning the rate-limit.
	ttlDur, ttlLabel, err := parseUIOverrideTTL(strings.TrimSpace(input.TTL))
	if err != nil {
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: err.Error()}
	}
	expiresAt := expiresAtFromTTL(ttlDur)

	// Validate & build the operation FIRST, so a bad request never burns
	// the rate-limit window — only a real write is rate-limited.
	var (
		ov          *featureflags.Override // nil => clear or a DID mutation
		didMutation overrideDIDMutation
		mutateDIDs  []string
	)
	switch action {
	case "on", "off":
		v := action == "on"
		o := featureflags.Override{Value: &v, ExpiresAt: expiresAt}
		if err := featureflags.ValidateOverride(key, o); err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "invalid: " + err.Error()}
		}
		ov = &o
	case "rollout":
		pct, err := strconv.Atoi(strings.TrimSpace(input.Rollout))
		if err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "rollout must be a number 0..100"}
		}
		o := featureflags.Override{Rollout: &pct, ExpiresAt: expiresAt}
		if err := featureflags.ValidateOverride(key, o); err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "invalid: " + err.Error()}
		}
		ov = &o
	case "dids", "add-dids":
		// Per-DID enablement: the flag resolves ON only
		// for the listed subject DIDs, evaluated at request time against the
		// OpenFeature targeting key. Lets an operator turn a Dynamic flag on
		// for just themselves (or a small cohort) live, no deploy.
		dids := parseDIDList(input.DIDs)
		if len(dids) == 0 {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "at least one DID is required"}
		}
		for _, d := range dids {
			if !didpkg.Valid(d) {
				return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "invalid DID: " + d}
			}
		}
		didMutation = overrideDIDAdd
		mutateDIDs = dids
	case "remove-did":
		dids := parseDIDList(input.DIDs)
		if len(dids) != 1 {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "exactly one DID is required"}
		}
		if !didpkg.Valid(dids[0]) {
			return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "invalid DID: " + dids[0]}
		}
		didMutation = overrideDIDRemove
		mutateDIDs = dids
	case "clear":
		// ov stays nil
	default:
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest, Message: "unknown action"}
	}

	if !limiter.allow() {

		return appcontrol.FlagMutationResult{Status: http.StatusTooManyRequests, Message: "too many writes, slow down"}
	}
	if didMutation != "" {
		baselineDIDs, baselineRollout := resolvedFlagTargeting(relayResolution, key)
		if _, err := persistMutateOverrideDIDs(
			overridesPath, auditPath, actor, reason, key, ttlLabel,
			didMutation, mutateDIDs, baselineDIDs, baselineRollout, expiresAt,
		); err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusInternalServerError, Message: "write failed"}
		}
	} else if ov != nil {
		if err := persistSetOverride(overridesPath, auditPath, actor, reason, key, ttlLabel, *ov); err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusInternalServerError, Message: "write failed"}
		}
	} else {
		if _, err := persistDeleteOverride(overridesPath, auditPath, actor, reason, key); err != nil {
			return appcontrol.FlagMutationResult{Status: http.StatusInternalServerError, Message: "write failed"}
		}
	}

	return appcontrol.FlagMutationResult{Status: http.StatusOK}
}
