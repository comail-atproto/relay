// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"fmt"
	"time"
)

// X-Comail-Send-At is the client-facing scheduling header (chainlink
// #1365 scheduled send / send-later). A member sets it on an inbound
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

// ParseSendAt reads and validates the X-Comail-Send-At header from the
// raw message bytes. It returns:
//
//   - the zero time and a nil error when the header is absent (the common
//     case — the message sends immediately, exactly as before #1365);
//   - the parsed, validated time and a nil error when the header is
//     present and in range (in the future, within MaxScheduleHorizon);
//   - the zero time and a non-nil error when the header is present but
//     unparseable or out of range (caller should reject the submission).
//
// now is passed in (rather than read from time.Time) so tests can drive
// the boundary behavior deterministically without monkey-patching the
// clock. The header value is matched case-insensitively per RFC 5322;
// only the first occurrence is honored (RFC 5322 §3.6 allows multiple
// but a scheduling instant is singular by intent).
//
// Out-of-range policy: a time in the past beyond schedulePastTolerance,
// or farther than MaxScheduleHorizon in the future, is REJECTED (not
// clamped). A rejected schedule is a client bug, and silently clamping
// would either drop the message into the immediate-send path (changing
// the member's intent) or hold it for 30 days (surprising). Returning an
// error lets the SMTP layer 5xx the submission so the client can correct
// it. A time within the past tolerance is clamped to "send now" by
// returning the zero time, since the member's intent ("send around now")
// is satisfied by immediate delivery.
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

// trimHeaderSpace trims leading/trailing ASCII whitespace (spaces and
// tabs, the RFC 5322 header WSP) and a single trailing CR if present.
// We avoid strings.TrimSpace only to keep this dependency-free of the
// surrounding import set; the result is equivalent for header values.
func trimHeaderSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
