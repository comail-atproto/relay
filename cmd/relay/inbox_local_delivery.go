// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// maxLocalDeliveryBytes keeps the encoded message inside one appcontrol
// request. Larger messages stay on SMTP.
const maxLocalDeliveryBytes = 700 << 10

var localDeliveryDigest = regexp.MustCompile(`^sha256-[0-9a-f]{64}$`)

func localDeliveryHash(label string, values ...string) string {
	hash := sha256.New()
	hash.Write([]byte(label))
	for _, value := range values {
		hash.Write([]byte{0})
		hash.Write([]byte(value))
	}
	return "sha256-" + hex.EncodeToString(hash.Sum(nil))
}

// localDeliveryKey names one recipient of one send. It has no attempt number,
// so each retry repeats the same write, and two sends of the same bytes stay
// two messages.
func localDeliveryKey(actor, operation, requestDigest, recipient string) string {
	return localDeliveryHash("comail-local-delivery-key-v1", actor, operation, requestDigest, recipient)
}

type inboxLocalRecipientResponse struct {
	Decision string `json:"decision"`
	Target   string `json:"target"`
}

type inboxLocalDeliveryRequest struct {
	Address string `json:"address"`
	Target  string `json:"target"`
	Key     string `json:"key"`
	Raw     []byte `json:"raw"`
}

type inboxLocalDeliveryResponse struct {
	Decision    string `json:"decision"`
	Fingerprint string `json:"fingerprint"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
}

// inboxLocalDelivery writes one Inbox member's message straight into another
// member's mailbox. It reports false only when the recipient was never chosen
// for this route, so SMTP can deliver. Once Inbox calls a recipient local, the
// mailbox binding is saved before the first write and every later attempt goes
// to that binding only, also after the route is turned off. A failure after
// that point is retried on this route, because a repeat with the same key
// cannot add a copy. On the last attempt an unconfirmed write is reported as
// uncertain, not failed.
func (h *submissionHandler) inboxLocalDelivery(accounting *pdsAccounting, requestDigest string, attempt uint32, raw []byte) func(context.Context, *relay.QueueEntry) (relay.DeliveryResult, bool) {
	return func(ctx context.Context, entry *relay.QueueEntry) (relay.DeliveryResult, bool) {
		started := time.Now()
		recipient := entry.To.Email
		result := relay.DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: recipient, Status: "deferred"}
		outcome := "unavailable"
		defer func() {
			if outcome == "smtp" {
				return
			}
			log.Printf("delivery.pds_local: did=%s recipient=%s outcome=%s elapsed_ms=%d", loghash.ForLog(entry.MemberDID), loghash.Recipient(recipient), outcome, time.Since(started).Milliseconds())
		}()
		// Only a comail.at address can be an Inbox mailbox. Inbox decides which.
		if !strings.EqualFold(recipientDomain(recipient), "comail.at") {
			outcome = "smtp"
			return result, false
		}
		target, err := h.store.PDSLocalTarget(ctx, accounting.actor, accounting.operation, recipient)
		if err != nil {
			return result, true
		}
		if target == "" {
			if h.inboxLocalDeliveries == nil || len(raw) == 0 || len(raw) > maxLocalDeliveryBytes {
				outcome = "smtp"
				return result, false
			}
			var resolved inboxLocalRecipientResponse
			if err := h.inboxLocalDeliveries.Call(ctx, "ResolveLocalRecipient", struct {
				Address string `json:"address"`
			}{recipient}, &resolved); err != nil {
				return result, true
			}
			if resolved.Decision == "external" {
				outcome = "smtp"
				return result, false
			}
			if resolved.Decision != "local" || !localDeliveryDigest.MatchString(resolved.Target) {
				return result, true
			}
			pinned, err := h.store.PinPDSLocalTarget(ctx, accounting.actor, accounting.operation, recipient, resolved.Target)
			if err != nil {
				return result, true
			}
			target = pinned
		}
		// From here a write may exist that this attempt cannot see.
		if attempt >= 5 {
			result.Status = relay.DeliveryStatusUncertain
		}
		if h.inboxLocalDeliveries == nil {
			outcome = "route_off"
			return result, true
		}
		key := localDeliveryKey(accounting.actor, accounting.operation, requestDigest, recipient)
		var delivered inboxLocalDeliveryResponse
		if err := h.inboxLocalDeliveries.Call(ctx, "DeliverLocal", inboxLocalDeliveryRequest{Address: recipient, Target: target, Key: key, Raw: raw}, &delivered); err != nil {
			outcome = "unconfirmed"
			return result, true
		}
		switch delivered.Decision {
		case "delivered":
			sum := sha256.Sum256(raw)
			if delivered.SHA256 != hex.EncodeToString(sum[:]) || delivered.Size != int64(len(raw)) || !localDeliveryDigest.MatchString(delivered.Fingerprint) {
				outcome = "invalid_receipt"
				return result, true
			}
			outcome = "delivered"
			result.Status = "sent"
			result.LocalReceipt = localDeliveryHash("comail-local-delivery-receipt-v1", target, key, delivered.Fingerprint, delivered.SHA256)
		case "rejected":
			// The same bytes were refused before any write, on every attempt.
			outcome = "rejected"
			result.Status = "failed"
		case "moved":
			outcome = "moved"
		default:
			outcome = "unconfirmed"
		}
		return result, true
	}
}

// configureInboxLocalDelivery connects the Inbox local delivery authority.
// With neither setting, every recipient is delivered over SMTP as before.
func (h *submissionHandler) configureInboxLocalDelivery(cfg *RelayConfig) error {
	if cfg.InboxLocalDeliverySocket == "" && cfg.InboxLocalDeliveryTokenFile == "" {
		return nil
	}
	if cfg.InboxLocalDeliverySocket == "" || cfg.InboxLocalDeliveryTokenFile == "" || cfg.PDSHostedDomainOwner == "" {
		return errors.New("inbox local delivery needs inboxLocalDeliverySocket, inboxLocalDeliveryTokenFile and pdsHostedDomainOwner")
	}
	data, err := os.ReadFile(cfg.InboxLocalDeliveryTokenFile)
	if err != nil {
		return errors.New("inbox local delivery credential unavailable")
	}
	wire, err := appcontrol.NewClient(cfg.InboxLocalDeliverySocket, "inbox-local-delivery", strings.TrimSpace(string(data)), 30*time.Second, nil)
	clear(data)
	if err != nil {
		return err
	}
	h.inboxLocalDeliveries = wire
	return nil
}
