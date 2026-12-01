// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// RecipientOutcome records the result of delivering a single recipient inside
// a multi-RCPT SMTP DATA. Emitted by the per-recipient loop in cmd/relay so
// the caller can decide whether the whole DATA should be accepted, rejected,
// or partially-failed.
type RecipientOutcome struct {
	// Recipient is the RCPT TO address.
	Recipient string
	// MsgID is the relaystore.messages row inserted for this recipient.
	// Zero when the failure happened before InsertMessage (e.g. DKIM sign).
	MsgID int64
	// Err is non-nil when the recipient could not be enqueued for any reason.
	Err error
}

// AggregateRecipientOutcomes summarizes a per-recipient delivery loop.
//
// Returns:
//   - succeeded, failed: per-recipient counts
//   - retryAll: true only when zero recipients succeeded; the caller should
//     return a transient SMTP error so the client retries the whole DATA.
//   - lastErr: a representative error from the failures (for logging)
//
// When at least one recipient succeeded, the caller MUST accept the DATA
// (return nil to the SMTP server). Returning a transient error in that case
// would cause the client to retry the entire DATA, duplicating the
// successfully-enqueued recipients — the bug fixed by this aggregator.
func AggregateRecipientOutcomes(outcomes []RecipientOutcome) (succeeded, failed int, retryAll bool, lastErr error) {
	for _, o := range outcomes {
		if o.Err == nil {
			succeeded++
			continue
		}
		failed++
		lastErr = o.Err
	}
	retryAll = succeeded == 0 && failed > 0
	return
}
