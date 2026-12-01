// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"

	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// WarmupDeliveryResult is the terminal outcome of a single warming send. It is a
// trimmed projection of the internal DeliveryResult — the warmer has no member
// DID, no spool entry, and no retry queue, so only these fields are meaningful.
type WarmupDeliveryResult struct {
	Recipient string // envelope recipient
	Status    string // delivery status, including provider blocks and undeliverable domains
	SMTPCode  int
	Error     string
}

// DeliverWarmup delivers a single, already-DKIM-signed warming message directly
// to the recipient's MX over SMTP :25, REUSING the relay's production delivery
// primitive (deliverMessageWith → deliverToMX): real MX lookup, EHLO override,
// opportunistic STARTTLS, and the ssrfguard dial control. It is deliberately a
// one-shot, queue-free path — the warmer sends 1–3 messages a day, so the full
// spool/retry queue would be overkill. The caller must persist each attempt and
// decide when a failure requires a pause rather than another delivery.
//
// from is the approved envelope sender, ehloDomain is the EHLO/HELO hostname,
// to is the operator recipient, and
// signedData is the complete RFC 5322 message including the DKIM-Signature
// header produced by WarmupSigner. No new SMTP code lives here — this is a thin
// adapter that maps the warmer's inputs onto the existing deliver path.
func DeliverWarmup(ctx context.Context, from, ehloDomain, to string, signedData []byte) WarmupDeliveryResult {
	entry := &QueueEntry{
		From: from,
		To:   NewRecipientFromEmail(to),
		Data: signedData,
	}
	res := deliverMessageWith(
		ctx, entry, ehloDomain,
		lookupDeliveryMX,
		func(ctx context.Context, mxHost string) (net.Conn, error) {
			d := net.Dialer{Timeout: defaultMXDialTimeout, Control: ssrfguard.DialControl}
			return d.DialContext(ctx, "tcp", mxHost+":25")
		},
	)
	return WarmupDeliveryResult{
		Recipient: res.Recipient,
		Status:    res.Status,
		SMTPCode:  res.SMTPCode,
		Error:     res.Error,
	}
}
