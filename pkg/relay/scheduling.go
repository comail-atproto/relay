// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"fmt"
	"time"
)

// X-Comail-Send-At schedules delivery. A member sets it on an inbound
// submission to request delivery no earlier than the given RFC3339
// instant. The relay reads it at intake, validates it, stamps the
// resulting time on the QueueEntry as ScheduledFor, and STRIPS it before
// DKIM signing so it never leaks to recipients (it is an internal routing
// instruction, not part of the user-facing message).
const SendAtHeader = "X-Comail-Send-At"

// MaxScheduleHorizon is the farthest-out scheduling instant the relay
// will accept. Beyond this the entry would sit in the queue + spool for
// an unbounded time, tying up capacity and obscuring stuck-message
// reconciliation. 30 days matches the "sane bound" called out in the
// #1365 spec; a longer horizon would warrant a separate deferred-send
// store rather than the live delivery queue.
const MaxScheduleHorizon = 30 * 24 * time.Hour

// schedulePastTolerance absorbs minor client/relay clock skew: an
// X-Comail-Send-At a few seconds in the past is treated as "send now"
// rather than rejected, so a client whose clock is a touch ahead of the
// relay doesn't get a surprising 5xx on a freshly-composed send-later.
// Anything older than this tolerance is a genuine out-of-range value and
// is rejected.
const schedulePastTolerance = 2 * time.Minute

// ParseSendAt reads the first X-Comail-Send-At header. Header names
// are case-insensitive. A missing or empty value sends immediately,
// as does a time within schedulePastTolerance before now.
//
// A valid timestamp from now through MaxScheduleHorizon is kept.
// An invalid timestamp or one outside the allowed time range
// returns an error so the caller can reject the submission.
func ParseSendAt(data []byte, now time.Time) (time.Time, error) {
	raw, ok := getHeaderValue(data, SendAtHeader)
	if !ok {
		return time.Time{}, nil
	}
	value := trimHeaderSpace(raw)
	if value == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		// Fall back to plain RFC3339 (no fractional seconds), which is
		// the most common hand-written form.
		t, err = time.Parse(time.RFC3339, value)
		if err != nil {
			return time.Time{}, fmt.Errorf("X-Comail-Send-At: unparseable timestamp %q: %w", value, err)
		}
	}

	// Reject times clearly in the past (a stale header is a client bug).
	if t.Before(now.Add(-schedulePastTolerance)) {
		return time.Time{}, fmt.Errorf("X-Comail-Send-At: scheduled time %s is in the past", t.Format(time.RFC3339))
	}
	// Reject times beyond the horizon (would park the entry indefinitely).
	if t.After(now.Add(MaxScheduleHorizon)) {
		return time.Time{}, fmt.Errorf("X-Comail-Send-At: scheduled time %s exceeds %d-day horizon", t.Format(time.RFC3339), int(MaxScheduleHorizon/(24*time.Hour)))
	}
	// Within the past tolerance → clamp to immediate send (zero time).
	if t.Before(now) {
		return time.Time{}, nil
	}
	return t, nil
}

// StripSendAtHeader removes every X-Comail-Send-At header from the raw
// message, preserving the body verbatim. Called at intake AFTER
// ParseSendAt has read the value but BEFORE DKIM signing, so the
// internal scheduling instruction never reaches recipients and is not
// covered by (or visible via) the member's signature. Delegates to the
// shared folded-line-aware stripper used by StripCategoryHeader.
func StripSendAtHeader(data []byte) []byte {
	return stripHeaderBytes(data, SendAtHeader)
}

// trimHeaderSpace trims leading ASCII spaces and tabs (RFC 5322 WSP)
// and trailing spaces, tabs, and CRs.
func trimHeaderSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
