// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// emitRelayAttemptEvent adds best-effort counters to the attempted recipient
// batch. Lookup errors do not block sending. The batch count also includes
// recipients whose queue insertion failed.
func emitRelayAttemptEvent(
	ctx context.Context,
	store *relaystore.Store,
	emitter *osprey.Emitter,
	member *relay.AuthMember,
	recipientCount int,
	contentFP string,
) {
	memberAge := int(time.Since(member.CreatedAt).Hours() / 24)
	now := time.Now().UTC()

	sendsLastHour, _ := store.GetRateCount(ctx, member.DID, relaystore.WindowHourly, now.Truncate(time.Hour))
	sendsLastMinute, _ := store.GetSendCountSince(ctx, member.DID, now.Add(-time.Minute))
	sendsLast5Min, _ := store.GetSendCountSince(ctx, member.DID, now.Add(-5*time.Minute))
	uniqueDomains, _ := store.GetUniqueRecipientDomainsSince(ctx, member.DID, now.Add(-time.Hour))
	_, bounced24h, _ := store.GetMessageCounts(ctx, member.DID, now.Add(-24*time.Hour))
	sameContentRecipients, _ := store.GetSameContentRecipientsSince(ctx, member.DID, contentFP, now.Add(-time.Hour))

	emitter.Emit(ctx, osprey.EventData{
		EventType:                      osprey.EventRelayAttempt,
		SenderDID:                      member.DID,
		SenderDomain:                   member.Domain,
		AccountClass:                   member.AccountClass,
		RecipientCount:                 recipientCount,
		SendCount:                      member.SendCount,
		MemberAgeDays:                  memberAge,
		SendsLastMinute:                sendsLastMinute,
		SendsLast5Minutes:              sendsLast5Min,
		SendsLastHour:                  sendsLastHour,
		HardBouncesLast24h:             int(bounced24h),
		UniqueRecipientDomainsLastHour: uniqueDomains,
		ContentFingerprint:             contentFP,
		SameContentRecipientsLastHour:  sameContentRecipients,
	})
}
