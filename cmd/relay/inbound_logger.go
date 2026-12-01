// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The SMTP adapter keeps relay parsing types out of relaystore.

import (
	"context"
	"log"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type relayInboundLogger struct {
	store *relaystore.Store
}

// LogInbound logs persistence errors without affecting SMTP delivery.
func (l *relayInboundLogger) LogInbound(ctx context.Context, e relay.InboundLogEntry) {
	_, _ = l.LogInboundReturningID(ctx, e)
}

// LogInboundReturningID returns the audit row ID for DMARC report references.
// A missing store or failed insert returns (0, false), never a fabricated ID.
func (l *relayInboundLogger) LogInboundReturningID(ctx context.Context, e relay.InboundLogEntry) (int64, bool) {
	if l.store == nil {
		return 0, false
	}
	id, err := l.store.InsertInboundMessage(ctx, &relaystore.InboundMessage{
		ReceivedAt:     e.ReceivedAt,
		EnvelopeFrom:   e.EnvelopeFrom,
		EnvelopeTo:     e.EnvelopeTo,
		LocalPart:      e.LocalPart,
		Domain:         e.Domain,
		Classification: e.Classification,
		MemberDID:      e.MemberDID,
		Subject:        e.Subject,
		SizeBytes:      e.SizeBytes,
		RawHeaders:     e.RawHeaders,
		PayloadSummary: e.PayloadSummary,
		Disposition:    e.Disposition,
	})
	if err != nil {
		// Redact the sender and hash the entire member recipient, including its domain.
		log.Printf("inbound.log_write_error: class=%s from=%s to=%s error=%v",
			e.Classification, loghash.Recipient(e.EnvelopeFrom), loghash.Member(e.EnvelopeTo), err)
		return 0, false
	}
	return id, true
}
