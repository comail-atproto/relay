// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"time"
)

// RecordSubmission records attempted recipients for a batch with no bypasses.
func (e *Engine) RecordSubmission(ctx context.Context, did string, recipients int, fingerprint string) {
	e.RecordSubmissionWithBypasses(ctx, did, recipients, 0, fingerprint)
}

// RecordSubmissionWithBypasses records attempted recipients and how many
// bypassed an unsubscribe suppression and were accepted for delivery.
// The content fingerprint may be empty.
//
// Safe to call on a nil engine — every hook short-circuits to a no-op
// so call sites don't need a nil guard. Errors are logged at warn
// level and absorbed; a sentinel write failure must NEVER bubble up to
// reject a submission that already passed the relay's own gates.
func (e *Engine) RecordSubmissionWithBypasses(ctx context.Context, did string, recipients, bypasses int, fingerprint string) {
	if e == nil || !e.enabled.Load() || did == "" {
		return
	}
	start := e.now()
	defer e.observeHook("submission", start)
	if err := e.store.RecordSentinelSubmissionWithBypasses(ctx, did, recipients, bypasses, fingerprint, start); err != nil {
		log.Printf("sentinel.record_submission_error: did=%s error=%v", did, err)
	}
}

// RecordBounce is called from the bounce processor (both the delivery
// hot path and the inbound :25 bounce handler). recipient is the raw
// recipient address; the hook hashes it before persisting so the
// sentinel_recipient_attempts table never holds PII at rest.
//
// Safe to call on a nil engine. Errors are logged and absorbed.
func (e *Engine) RecordBounce(ctx context.Context, did, recipient string) {
	if e == nil || !e.enabled.Load() || did == "" {
		return
	}
	start := e.now()
	defer e.observeHook("bounce", start)
	if err := e.store.RecordSentinelBounce(ctx, did, hashRecipient(recipient), start); err != nil {
		log.Printf("sentinel.record_bounce_error: did=%s error=%v", did, err)
	}
}

// RecordComplaint is called from the inbound FBL/ARF handler when a
// complaint is attributed to a known member.
//
// Safe to call on a nil engine. Errors are logged and absorbed.
func (e *Engine) RecordComplaint(ctx context.Context, did string) {
	if e == nil || !e.enabled.Load() || did == "" {
		return
	}
	start := e.now()
	defer e.observeHook("complaint", start)
	if err := e.store.RecordSentinelComplaint(ctx, did, start); err != nil {
		log.Printf("sentinel.record_complaint_error: did=%s error=%v", did, err)
	}
}

// recipientDomain extracts the lowercased domain portion of an email
// address. Returns empty string for inputs without an @ sign (e.g. a
// bare local-part appearing somewhere unexpected). The
// recipient_concentration rule keys off this value, so we keep it
// case-insensitive (matching DNS).
func recipientDomain(addr string) string {
	at := -1
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == '@' {
			at = i
			break
		}
	}
	if at < 0 || at == len(addr)-1 {
		return ""
	}
	domain := addr[at+1:]
	out := make([]byte, len(domain))
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return string(out)
}

// RecordRecipientAttempt records that the sender targeted a recipient,
// independent of outcome. Populates sentinel_recipient_attempts for
// list_washing detection and bumps the per-window recipient-
// domain counter (drives recipient_concentration entropy). Called once
// per (DID, recipient) at enqueue time; cheap because both writes are
// PK-indexed upserts.
//
// Safe to call on a nil engine. Errors are logged and absorbed.
func (e *Engine) RecordRecipientAttempt(ctx context.Context, did, recipient string) {
	if e == nil || !e.enabled.Load() || did == "" || recipient == "" {
		return
	}
	start := e.now()
	defer e.observeHook("recipient_attempt", start)
	if err := e.store.RecordSentinelRecipientAttempt(ctx, did, hashRecipient(recipient), start); err != nil {
		log.Printf("sentinel.record_recipient_attempt_error: did=%s error=%v", did, err)
	}
	if domain := recipientDomain(recipient); domain != "" {
		if err := e.store.RecordSentinelRecipientDomain(ctx, did, domain); err != nil {
			log.Printf("sentinel.record_recipient_domain_error: did=%s domain=%s error=%v", did, domain, err)
		}
	}
}

// observeHook records hook duration to the metrics histogram. Safe
// when metrics is nil (early startup) — the call is just skipped.
func (e *Engine) observeHook(hook string, start time.Time) {
	if e == nil || e.metrics == nil {
		return
	}
	e.metrics.HookDuration.WithLabelValues(hook).Observe(e.now().Sub(start).Seconds())
}

// hashRecipient returns a stable, non-reversible identifier for a
// recipient address. SHA-256 hex; lowercased input so casing
// inconsistencies don't fragment the attempt table.
func hashRecipient(addr string) string {
	if addr == "" {
		return ""
	}
	low := make([]byte, len(addr))
	for i := 0; i < len(addr); i++ {
		c := addr[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		low[i] = c
	}
	sum := sha256.Sum256(low)
	return hex.EncodeToString(sum[:])
}
