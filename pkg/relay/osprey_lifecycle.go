// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// OspreyLabelDetail is operator evidence. Owners receive only lifecycle times.
type OspreyLabelDetail struct {
	Name, Reason, StartedAt, ExpiresAt, RecoveryMode string
}

// Osprey expires a state only when every reason has expired, with five seconds
// of clock grace. Missing or malformed expiry retains the safety restriction.
func (s ospreyLabelState) detail(name string, now time.Time) (OspreyLabelDetail, bool) {
	detail, _, active := s.detailWithExpiry(name, now)
	return detail, active
}

func (s ospreyLabelState) detailWithExpiry(name string, now time.Time) (OspreyLabelDetail, time.Time, bool) {
	detail := OspreyLabelDetail{Name: name, RecoveryMode: "operator_review"}
	if s.Status != 1 {
		return detail, time.Time{}, false
	}
	var reasons map[string]ospreyLabelReason
	if len(s.Reasons) != 0 {
		if err := json.Unmarshal(s.Reasons, &reasons); err != nil {
			reasons = nil
		}
	}
	var start, expiry time.Time
	finite := len(reasons) > 0
	keys := make([]string, 0, len(reasons))
	for key := range reasons {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	descriptions := make([]string, 0, len(keys))
	for _, key := range keys {
		r := reasons[key]
		descriptions = append(descriptions, key+": "+r.Description)
		if created, err := time.Parse(time.RFC3339Nano, r.CreatedAt); err == nil && (start.IsZero() || created.Before(start)) {
			start = created
		}
		end, err := time.Parse(time.RFC3339Nano, r.ExpiresAt)
		if err != nil {
			finite = false
		} else if end.After(expiry) {
			expiry = end
		}
	}
	detail.Reason = strings.Join(descriptions, "; ")
	if !start.IsZero() {
		detail.StartedAt = start.UTC().Format(time.RFC3339)
	}
	if finite {
		expiry = expiry.Add(5 * time.Second)
		detail.ExpiresAt = expiry.UTC().Format(time.RFC3339)
		detail.RecoveryMode = "automatic_retry"
		if now.After(expiry) {
			return detail, time.Time{}, false
		}
		return detail, expiry, true
	}
	return detail, time.Time{}, true
}

// isRestrictivePolicyLabel reports whether a label can change sending policy.
// Observation-only and positive labels carry finite expiries too, but their
// expiry must not invalidate a cached decision: doing so deferred ordinary
// senders during an Osprey outage and ignored failClosedOnColdCache.
func isRestrictivePolicyLabel(name string) bool {
	switch name {
	case "auto_suspended", "domain_spray_suspended", "content_spray_extreme", "complaint_received", "burst_warming":
		return true
	}
	return false
}

// isPolicyLabel reports whether policyFromLabels reads the label. Finite
// expiries of these labels bound the cached decision; observation-only labels
// (new_member_suspicious, rate_limited, ...) do not.
func isPolicyLabel(name string) bool {
	return isRestrictivePolicyLabel(name) || name == "highly_trusted"
}

func activeLabelDetails(states map[string]ospreyLabelState, now time.Time) (map[string]struct{}, map[string]OspreyLabelDetail, map[string]time.Time, time.Time) {
	out := make(map[string]struct{}, len(states))
	details := make(map[string]OspreyLabelDetail)
	labelExpires := make(map[string]time.Time)
	var expiresAt time.Time
	for name, state := range states {
		detail, end, active := state.detailWithExpiry(name, now)
		if !active {
			continue
		}
		out[name] = struct{}{}
		details[name] = detail
		if isPolicyLabel(name) && !end.IsZero() {
			labelExpires[name] = end
			if expiresAt.IsZero() || end.Before(expiresAt) {
				expiresAt = end
			}
		}
	}
	return out, details, labelExpires, expiresAt
}

// staleRemainingLabels drops labels whose own expiry has passed from a
// complete cache entry being served stale. It reports whether a restrictive
// label expired and whether an unexpired hard block still remains, so one
// expiring label (burst_warming, highly_trusted) cannot discard an indefinite
// auto_suspended — or force a cold-cache deferral — during an outage.
func staleRemainingLabels(entry *ospreyEntry, now time.Time) (map[string]struct{}, bool, bool) {
	expires := make(map[string]time.Time, len(entry.labelExpires))
	for name, end := range entry.labelExpires {
		expires[name] = end
	}
	for name, detail := range entry.details {
		if _, ok := expires[name]; ok || !isPolicyLabel(name) || detail.ExpiresAt == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, detail.ExpiresAt); err == nil {
			expires[name] = parsed.UTC()
		}
	}
	remaining := make(map[string]struct{}, len(entry.activeLabels))
	if len(expires) == 0 && !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
		// The entry predates per-label expiries: expiresAt was the earliest
		// restrictive expiry, with no attribution. Drop restrictive labels.
		restrictiveExpired := false
		for name := range entry.activeLabels {
			if isRestrictivePolicyLabel(name) {
				restrictiveExpired = true
				continue
			}
			remaining[name] = struct{}{}
		}
		return remaining, restrictiveExpired, false
	}
	restrictiveExpired := false
	remainingHasBlock := false
	for name := range entry.activeLabels {
		if end, finite := expires[name]; finite && !now.Before(end) {
			if isRestrictivePolicyLabel(name) {
				restrictiveExpired = true
			}
			continue
		}
		remaining[name] = struct{}{}
		switch name {
		case "auto_suspended", "domain_spray_suspended", "content_spray_extreme", "complaint_received":
			remainingHasBlock = true
		}
	}
	return remaining, restrictiveExpired, remainingHasBlock
}

func ownerSafeLabelDetails(labels map[string]struct{}, details map[string]OspreyLabelDetail) map[string]OspreyLabelDetail {
	out := make(map[string]OspreyLabelDetail, 3)
	for _, name := range []string{"auto_suspended", "domain_spray_suspended", "content_spray_extreme", "burst_warming"} {
		if _, active := labels[name]; active {
			if detail, ok := details[name]; ok {
				detail.Reason = ""
				out[name] = detail
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (e *OspreyEnforcer) policyWithEvidence(did string, labels map[string]struct{}) *LabelPolicy {
	policy := policyFromLabels(labels)
	e.mu.RLock()
	defer e.mu.RUnlock()
	if entry := e.cache[did]; entry != nil && entry.complete && len(entry.details) > 0 {
		policy.LabelDetails = ownerSafeLabelDetails(labels, entry.details)
	}
	return policy
}
