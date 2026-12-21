// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "github.com/comail-atproto/comail-relay/pkg/relay"

func pdsDeliveryOutcome(recipient string, result relay.DeliveryResult) pdsOutcome {
	outcome := pdsOutcome{Recipient: recipient, Status: "ambiguous"}
	switch result.Status {
	case "sent":
		if result.SMTPCode >= 200 && result.SMTPCode < 300 {
			outcome.Status, outcome.SMTPCode = "accepted", result.SMTPCode
		} else if result.SMTPCode == 0 && result.LocalReceipt != "" {
			outcome.Status, outcome.Receipt = "accepted", result.LocalReceipt
		}
	case "bounced", relay.DeliveryStatusUndeliverable, relay.DeliveryStatusProviderBlocked:
		if result.SMTPCode >= 500 && result.SMTPCode < 600 {
			outcome.Status, outcome.SMTPCode = "rejected", result.SMTPCode
		}
	case "deferred":
		outcome.Status = "retry"
		if result.SMTPCode >= 400 && result.SMTPCode < 500 {
			outcome.SMTPCode = result.SMTPCode
		}
	case relay.DeliveryStatusProviderHeld, relay.DeliveryStatusAuthorizationDeferred:
		outcome.Status = "retry"
	case "failed", relay.DeliveryStatusAuthorizationBlocked:
		outcome.Status = "failed"
	case relay.DeliveryStatusUncertain:
		outcome.Status = "ambiguous"
	}
	return outcome
}
