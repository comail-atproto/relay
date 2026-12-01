// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

type bounceSentinel interface {
	RecordBounce(ctx context.Context, did, recipient string)
}

type deliveryResultHandler struct {
	store           *relaystore.Store
	metrics         *relay.Metrics
	ospreyEmitter   *osprey.Emitter
	bounceProcessor *relay.BounceProcessor
	// Nil sentinel disables per-sender bounce recording.
	sentinel bounceSentinel
	// Warmup bounces open destination circuits to stop repeated sends to rejecting receivers.
	warmupBreaker *relay.DestinationCircuitBreaker
	// A nil emitter skips member webhook notifications.
	webhookEmitter *webhooks.Emitter
}

func (h *deliveryResultHandler) Handle(result relay.DeliveryResult) {
	// Shared-platform sends have synthetic DIDs and no messages row. Handle them
	// separately so they do not produce false orphan reports or member reputation events.
	if isSharedPlatformWarmupDID(result.MemberDID) {
		h.handleSharedPlatformWarmup(result)
		return
	}
	status := result.Status
	if status == relay.DeliveryStatusUncertain {
		recorded, err := h.store.MarkMessageDeliveryUnknown(context.Background(), result.EntryID, result.MemberDID, result.Recipient)
		if err != nil {
			log.Printf("delivery.update_error: entry_id=%d status=delivery_unknown error=%v", result.EntryID, err)
			return
		}
		if !recorded {
			return
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupDeliveryUnknown)
		h.emitWebhookForResult(result, relaystore.WebhookEventMessageDeliveryUnknown, "")
		return // Acceptance is unknown; no bounce or sender-reputation feedback.
	}

	if status == "sent" {
		if err := h.store.UpdateMessageStatus(context.Background(), result.EntryID, relaystore.MsgSent, result.SMTPCode); err != nil {
			if errors.Is(err, relaystore.ErrMessageNotFound) {
				log.Printf("delivery.orphan: entry_id=%d status=sent — DB row missing", result.EntryID)
				h.metrics.OrphanDeliveries.WithLabelValues("sent").Inc()
			} else {
				log.Printf("delivery.update_error: entry_id=%d status=sent error=%v", result.EntryID, err)
			}
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupSent)
		h.ospreyEmitter.Emit(context.Background(), osprey.EventData{
			EventType:       osprey.EventDeliveryResult,
			SenderDID:       result.MemberDID,
			RecipientDomain: recipientDomain(result.Recipient),
			DeliveryStatus:  "sent",
			SMTPCode:        result.SMTPCode,
		})
		h.emitWebhookForResult(result, relaystore.WebhookEventMessageDelivered, "")
		return
	}

	// Provider blocks concern the shared sending network, not member reputation.
	// Record the failure and provider hold without member bounce accounting.
	if status == relay.DeliveryStatusProviderBlocked {
		if err := h.store.UpdateMessageStatus(context.Background(), result.EntryID, relaystore.MsgFailed, result.SMTPCode); err != nil {
			if errors.Is(err, relaystore.ErrMessageNotFound) {
				log.Printf("delivery.orphan: entry_id=%d status=provider_blocked — DB row missing", result.EntryID)
				h.metrics.OrphanDeliveries.WithLabelValues("provider_blocked").Inc()
			} else {
				log.Printf("delivery.update_error: entry_id=%d status=provider_blocked error=%v", result.EntryID, err)
			}
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupBounced)
		h.recordProviderPolicyBlock(result)
		// Notify the member while keeping this provider failure out of reputation accounting.
		h.emitWebhookForResult(result, relaystore.WebhookEventMessageBounced, "hard")
		return
	}

	// An exhausted provider hold closes the message without contacting its recipient.
	// Notify the member without recording a sender bounce.
	if status == relay.DeliveryStatusProviderHoldExpired {
		if err := h.store.UpdateMessageStatus(context.Background(), result.EntryID, relaystore.MsgFailed, 0); err != nil {
			if errors.Is(err, relaystore.ErrMessageNotFound) {
				log.Printf("delivery.orphan: entry_id=%d status=provider_hold_expired — DB row missing", result.EntryID)
				h.metrics.OrphanDeliveries.WithLabelValues("provider_hold_expired").Inc()
			} else {
				log.Printf("delivery.update_error: entry_id=%d status=provider_hold_expired error=%v", result.EntryID, err)
			}
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupFailed)
		h.emitWebhookForResult(result, relaystore.WebhookEventMessageBounced, "soft")
		return
	}

	// Authorization failures never contacted the recipient MX. Record local failure
	// without bounce, suppression, or reputation side effects.
	if status == relay.DeliveryStatusAuthorizationBlocked {
		if err := h.store.UpdateMessageStatus(context.Background(), result.EntryID, relaystore.MsgFailed, 0); err != nil {
			if errors.Is(err, relaystore.ErrMessageNotFound) {
				log.Printf("delivery.orphan: entry_id=%d status=authorization_blocked — DB row missing", result.EntryID)
				h.metrics.OrphanDeliveries.WithLabelValues("authorization_blocked").Inc()
			} else {
				log.Printf("delivery.update_error: entry_id=%d status=authorization_blocked error=%v", result.EntryID, err)
			}
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupFailed)
		return
	}

	// A null MX declares that the recipient domain accepts no mail. Notify the
	// member of permanent failure without treating it as evidence about the sender.
	if status == relay.DeliveryStatusUndeliverable {
		if err := h.store.UpdateMessageStatusWithBounce(context.Background(), result.EntryID, relaystore.MsgFailed, result.SMTPCode, "5.1.10", result.Error); err != nil {
			if errors.Is(err, relaystore.ErrMessageNotFound) {
				log.Printf("delivery.orphan: entry_id=%d status=undeliverable — DB row missing", result.EntryID)
				h.metrics.OrphanDeliveries.WithLabelValues("undeliverable").Inc()
			} else {
				log.Printf("delivery.update_error: entry_id=%d status=undeliverable error=%v", result.EntryID, err)
			}
		}
		h.updateOwnedDomainDelivery(result, relaystore.OpWarmupBounced)
		h.emitWebhookForResult(result, relaystore.WebhookEventMessageBounced, "hard")
		return
	}

	if err := h.store.UpdateMessageStatusWithBounce(context.Background(), result.EntryID, relaystore.MsgBounced, result.SMTPCode, relay.BounceEnhancedStatus(result.SMTPCode, result.Error), result.Error); err != nil {
		if errors.Is(err, relaystore.ErrMessageNotFound) {
			log.Printf("delivery.orphan: entry_id=%d status=bounced — DB row missing", result.EntryID)
			h.metrics.OrphanDeliveries.WithLabelValues("bounced").Inc()
		} else {
			log.Printf("delivery.update_error: entry_id=%d status=bounced error=%v", result.EntryID, err)
		}
	}
	h.updateOwnedDomainDelivery(result, relaystore.OpWarmupBounced)
	hardBounce := result.SMTPCode >= 500 && result.SMTPCode < 600
	if hardBounce {
		h.metrics.BouncesTotal.WithLabelValues("hard").Inc()
	} else {
		h.metrics.BouncesTotal.WithLabelValues("soft").Inc()
	}

	h.ospreyEmitter.Emit(context.Background(), osprey.EventData{
		EventType:       osprey.EventDeliveryResult,
		SenderDID:       result.MemberDID,
		RecipientDomain: recipientDomain(result.Recipient),
		DeliveryStatus:  "bounced",
		SMTPCode:        result.SMTPCode,
	})
	bounceType := "soft"
	if hardBounce {
		bounceType = "hard"
	}
	h.emitWebhookForResult(result, relaystore.WebhookEventMessageBounced, bounceType)

	messageID := ""
	if msg, err := h.store.GetMessage(context.Background(), result.EntryID); err == nil && msg != nil {
		messageID = msg.MessageID
	}
	if !hardBounce {
		if err := h.bounceProcessor.RecordSoftBounceForMessage(
			context.Background(), result.MemberDID, messageID, result.Recipient, result.Error,
		); err != nil {
			log.Printf("bounce.soft_process_error: did=%s entry_id=%d error=%v",
				loghash.ForLog(result.MemberDID), result.EntryID, err)
		}
		return
	}

	if h.sentinel != nil {
		h.sentinel.RecordBounce(context.Background(), result.MemberDID, result.Recipient)
	}
	action, err := h.bounceProcessor.RecordBounceForMessage(
		context.Background(), result.MemberDID, messageID, result.Recipient, result.Error,
	)
	if err != nil {
		log.Printf("bounce.process_error: did=%s entry_id=%d error=%v",
			result.MemberDID, result.EntryID, err)
	} else if action != "none" {
		log.Printf("bounce.action: did=%s entry_id=%d action=%s",
			result.MemberDID, result.EntryID, action)
		if action == "suspend" {
			h.ospreyEmitter.Emit(context.Background(), osprey.EventData{
				EventType: osprey.EventMemberSuspended,
				SenderDID: result.MemberDID,
				Reason:    "bounce_rate_exceeded",
			})
		}
	}

	// Only enhanced status codes identifying permanent address failure create
	// pool-wide suppressions. Policy blocks and full mailboxes do not prove an
	// address is gone, even when their response counts as a member hard bounce.
	if added, err := h.bounceProcessor.RecordAddressFailure(
		context.Background(), result.MemberDID, result.Recipient, "", result.Error,
	); err != nil {
		log.Printf("bounce.suppression_error: did=%s entry_id=%d error=%v",
			loghash.ForLog(result.MemberDID), result.EntryID, err)
	} else if added {
		h.metrics.SuppressionsRecorded.WithLabelValues(relaystore.SuppressionSourceBounce).Inc()
		log.Printf("bounce.suppressed: did=%s entry_id=%d recipient=%s",
			loghash.ForLog(result.MemberDID), result.EntryID, loghash.Recipient(result.Recipient))
	}
}

// updateOwnedDomainDelivery looks up the messages row for its Message-ID, then
// updates the corresponding warming row for .warmup@ messages. EntryID identifies
// the messages row, not the warming row. Missing messages are ignored; update
// errors are logged without interrupting delivery handling.
func (h *deliveryResultHandler) updateOwnedDomainDelivery(result relay.DeliveryResult, status string) {
	ctx := context.Background()
	msg, err := h.store.GetMessage(ctx, result.EntryID)
	if err != nil || msg == nil {
		return
	}
	if !strings.Contains(msg.MessageID, ".warmup@") {
		return
	}
	if err := h.store.UpdateWarmupSendStatusByMessageIDBestEffort(ctx, msg.MessageID, status, result.SMTPCode, result.Error); err != nil {
		log.Printf("delivery.owned_domain_update_error: entry_id=%d message_id=%s status=%s error=%v",
			result.EntryID, msg.MessageID, status, err)
	}
}

// isSharedPlatformWarmupDID matches the synthetic operator namespace.
// Member-domain warming uses real member DIDs and the regular delivery path.
func isSharedPlatformWarmupDID(did string) bool {
	return strings.HasPrefix(did, "did:operator:")
}

// handleSharedPlatformWarmup updates operator warming records and destination
// circuits without member orphan checks, webhooks, or reputation hooks. Ordinary
// bounces still increment relay bounce metrics; provider blocks and null MX do not.
func (h *deliveryResultHandler) handleSharedPlatformWarmup(result relay.DeliveryResult) {
	if result.Status == relay.DeliveryStatusUncertain {
		if result.EntryID > 0 {
			if _, err := h.store.MarkOperatorWarmupDeliveryUnknown(context.Background(), result.EntryID, result.Recipient); err != nil {
				log.Printf("delivery.opwarmup_update_error: entry_id=%d status=delivery_unknown error=%v", result.EntryID, err)
			}
		}
		log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=delivery_unknown", result.MemberDID, recipientDomain(result.Recipient)) // pii-ok: guarded did:operator synthetic identity
		return
	}

	// A positive EntryID identifies a warming row. Zero skips the update;
	// missing rows and database errors are logged without stopping delivery handling.
	if result.EntryID > 0 {
		status := relaystore.OpWarmupBounced
		if result.Status == "sent" {
			status = relaystore.OpWarmupSent
		} else if result.Status == relay.DeliveryStatusProviderHoldExpired {
			status = relaystore.OpWarmupFailed
		}
		if err := h.store.UpdateOperatorWarmupSendStatusByID(context.Background(), result.EntryID, status, result.SMTPCode, result.Error); err != nil {
			log.Printf("delivery.opwarmup_update_error: entry_id=%d status=%s error=%v", result.EntryID, status, err)
		}
	}

	if result.Status == "sent" {
		log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=sent smtp_code=%d",
			result.MemberDID, recipientDomain(result.Recipient), result.SMTPCode)
		return
	}
	if result.Status == relay.DeliveryStatusProviderBlocked {
		h.recordProviderPolicyBlock(result)
		log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=provider_blocked provider=%s reason=%s smtp_code=%d error=%s",
			result.MemberDID, recipientDomain(result.Recipient), result.Provider, result.ProviderReason, result.SMTPCode, result.Error) // pii-ok: guarded did:operator synthetic identity
		if h.warmupBreaker != nil {
			h.warmupBreaker.RecordBounce(result.Recipient)
		}
		return
	}
	if result.Status == relay.DeliveryStatusUndeliverable {
		log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=undeliverable smtp_code=%d error=%s",
			result.MemberDID, recipientDomain(result.Recipient), result.SMTPCode, result.Error) // pii-ok: guarded did:operator synthetic identity
		if h.warmupBreaker != nil {
			h.warmupBreaker.RecordBounce(result.Recipient)
		}
		return
	}
	if result.Status == relay.DeliveryStatusProviderHoldExpired {
		log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=provider_hold_expired provider=%s error=%s",
			result.MemberDID, recipientDomain(result.Recipient), result.Provider, result.Error) // pii-ok: guarded did:operator synthetic identity
		return
	}
	// The queue reports its final outcome here; remaining failures count as bounces.
	log.Printf("opwarmup.delivery_result: did=%s to_domain=%s status=bounced smtp_code=%d error=%s",
		result.MemberDID, recipientDomain(result.Recipient), result.SMTPCode, result.Error)
	if result.SMTPCode >= 500 {
		h.metrics.BouncesTotal.WithLabelValues("hard").Inc()
	} else {
		h.metrics.BouncesTotal.WithLabelValues("soft").Inc()
	}
	if h.warmupBreaker != nil {
		h.warmupBreaker.RecordBounce(result.Recipient)
	}
}

func (h *deliveryResultHandler) recordProviderPolicyBlock(result relay.DeliveryResult) {
	provider := result.Provider
	reason := result.ProviderReason
	if provider == "" {
		provider = "unknown"
	}
	if reason == "" {
		reason = "unknown"
	}
	h.metrics.ProviderBlocksTotal.WithLabelValues(provider, reason).Inc()
	hold, opened, err := h.store.RecordProviderPolicyBlock(context.Background(), provider, reason, result.SMTPCode)
	if err != nil {
		log.Printf("delivery.provider_hold_open_error: provider=%s reason=%s error=%v", provider, reason, err)
	} else {
		h.metrics.ProviderHoldsActive.WithLabelValues(provider).Set(1)
		log.Printf("delivery.provider_hold_open: provider=%s hold_id=%d opened=%t trigger_count=%d",
			provider, hold.ID, opened, hold.BlockCount)
	}
	log.Printf("delivery.provider_policy_block: did=%s to_domain=%s provider=%s reason=%s smtp_code=%d",
		loghash.ForLog(result.MemberDID), recipientDomain(result.Recipient), provider, reason, result.SMTPCode)
}

// emitWebhookForResult enriches the event from the messages row when available.
// A nil emitter skips notification. The entry-based source key deduplicates
// repeated emissions of the same event to an endpoint.
func (h *deliveryResultHandler) emitWebhookForResult(result relay.DeliveryResult, eventType, bounceType string) {
	if h.webhookEmitter == nil {
		return
	}
	ctx := context.Background()
	msg, err := h.store.GetMessage(ctx, result.EntryID)
	messageID := ""
	senderDomain := ""
	if err == nil && msg != nil {
		messageID = msg.MessageID
		if i := strings.LastIndex(msg.FromAddr, "@"); i > 0 {
			senderDomain = msg.FromAddr[i+1:]
		}
	}
	data := map[string]any{
		"messageId": messageID,
		"recipient": result.Recipient,
		"smtpCode":  result.SMTPCode,
	}
	if eventType == relaystore.WebhookEventMessageDeliveryUnknown {
		data["status"] = relaystore.MsgDeliveryUnknown
		data["diagnostic"] = result.Error
	}
	if eventType == relaystore.WebhookEventMessageBounced {
		data["bounceType"] = bounceType
		data["diagnostic"] = result.Error
	}
	h.webhookEmitter.Emit(ctx, result.MemberDID, senderDomain, eventType,
		fmt.Sprintf("entry:%d", result.EntryID), data)
}
