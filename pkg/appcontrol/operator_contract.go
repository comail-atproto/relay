// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// OperatorStore is the version 1 authority contract consumed by operator.
// Additive operations are compatible; changing a request or result requires
// a new protocol version. SQL transactions remain inside the authority.
type OperatorStore interface {
	GetSentinelProfile(ctx context.Context, did string) (*relaystore.SentinelProfile, error)
	AckSentinelAlert(ctx context.Context, id int64, actor string, now time.Time) (*relaystore.AckResult, error)
	AdminAddSuppression(ctx context.Context, memberDID, recipient, actor, reason string) (added bool, err error)
	AdminRemoveSuppression(ctx context.Context, memberDID, recipient, actor, reason string) (removed bool, err error)
	AllMembersComplaintCount(ctx context.Context, since time.Time) (int64, error)
	AllMembersMessageCounts(ctx context.Context, since time.Time) (total int64, bounced int64, err error)
	ClearBounce(ctx context.Context, rowID int64, actor, reason string) (cleared bool, err error)
	ClearDomainWarmingOverride(ctx context.Context, did, domain string) error
	ClearMemberWarmingOverride(ctx context.Context, did string) error
	CountActiveSentinelAlerts(ctx context.Context) (int64, error)
	CountDeadLetterNotifications(ctx context.Context) (int, error)
	CountEventsByAction(ctx context.Context, since time.Time) (map[string]int64, error)
	CountEventsByActionForSender(ctx context.Context, did string) (map[string]int64, error)
	CountLabelsApplied(ctx context.Context, since time.Time) (map[string]int64, error)
	CountOperatorWarmupSends(ctx context.Context, since time.Time) (total, sent, bounced int64, err error)
	CountOperatorWarmupSendsByDomain(ctx context.Context, since time.Time) ([]relaystore.OperatorWarmupDomainStat, error)
	CountRelayRejectedSince(ctx context.Context, senderDID string, since time.Time) (int64, error)
	CountSenderFailures(ctx context.Context, did string) (int, error)
	CountWarmupSendsByKind(ctx context.Context, since time.Time) ([]relaystore.WarmupIdentityCount, error)
	CountWarmupSendsBySeed(ctx context.Context, since time.Time) ([]relaystore.WarmupSeedFrequency, error)
	DMARCAggregateTotals(ctx context.Context, since time.Time) (total, pass int64, err error)
	DMARCDailyCounts(ctx context.Context, domain string, days int) ([]relaystore.DMARCDailyCount, error)
	DMARCOtherSourceAggregateTotals(ctx context.Context, since time.Time) (total, pass int64, err error)
	DMARCWorstDomains(ctx context.Context, since time.Time, minRecords, limit int) ([]relaystore.DMARCPassRate, error)
	DeleteDeadLetterNotification(ctx context.Context, id int64) (bool, error)
	DeleteWarmupSeed(ctx context.Context, email string) error
	DeliveryHealth(ctx context.Context) (relaystore.DeliveryHealth, error)
	EnqueueRevocation(ctx context.Context, did, reason string) error
	GetDMARCReport(ctx context.Context, id int64) (*relaystore.DMARCReportRow, error)
	GetInboundMessage(ctx context.Context, id int64) (*relaystore.InboundMessage, error)
	GetMemberMailState(ctx context.Context, did string) (*relaystore.MemberMailState, error)
	// Optional: older authorities do not expose a list of paused sending domains.
	ListPausedSendingDomains(ctx context.Context, after string) (relaystore.PausedSendingDomainsPage, error)
	GetProviderDeliveryHold(ctx context.Context, id int64) (relaystore.ProviderDeliveryHold, error)
	GrantProviderDeliveryProbe(ctx context.Context, id int64) (bool, error)
	InsertMemberReviewNote(ctx context.Context, n *relaystore.MemberReviewNote) (int64, error)
	InsertWarmupSeed(ctx context.Context, email string) error
	LatestSuspendEvent(ctx context.Context, senderDID string) (*relaystore.RelayEvent, error)
	LifetimeStats(ctx context.Context) (relaystore.LifetimeStats, error)
	ListAllSuppressions(ctx context.Context, f relaystore.SuppressionListFilter) ([]relaystore.SuppressionRecord, error)
	ListBounces(ctx context.Context, f relaystore.BounceListFilter) ([]relaystore.BounceRecord, error)
	ListDIDsReactivatedSince(ctx context.Context, since time.Time) ([]string, error)
	ListDMARCReports(ctx context.Context, f relaystore.DMARCReportFilter) ([]relaystore.DMARCReportRow, error)
	ListDeadLetterNotificationsPage(ctx context.Context, limit, offset int) ([]relaystore.Notification, error)
	ListEventsForSenderPage(ctx context.Context, did string, hasCursor bool, cursorTime time.Time, cursorID int64, limit int) ([]relaystore.RelayEvent, error)
	ListInboundMessages(ctx context.Context, f relaystore.ListInboundFilter) ([]relaystore.InboundMessage, error)
	ListMemberReviewNotes(ctx context.Context, did string) ([]relaystore.MemberReviewNote, error)
	ListMemberReviewNotesPage(ctx context.Context, did string, limit, offset int) ([]relaystore.MemberReviewNote, error)
	ListOperatorActionsPage(ctx context.Context, f relaystore.OperatorActionFilter) (out []relaystore.OperatorAction, hasMore bool, err error)
	ListOperatorWarmupSendsFiltered(ctx context.Context, limit int, since time.Time, status, kind string) ([]relaystore.OperatorWarmupSend, error)
	ListProviderDeliveryHolds(ctx context.Context, limit int) ([]relaystore.ProviderDeliveryHold, error)
	ListRelayEvents(ctx context.Context, f relaystore.ListRelayEventsFilter) ([]relaystore.RelayEvent, error)
	ListSentinelAlerts(ctx context.Context, filter relaystore.SentinelAlertFilter) ([]relaystore.SentinelAlert, error)
	ListSuppressionsPage(ctx context.Context, memberDID string, limit, offset int) ([]relaystore.Suppression, error)
	ListWarmupOurDomains(ctx context.Context) ([]relaystore.WarmupOurDomainRow, error)
	ListWarmupSeeds(ctx context.Context) ([]relaystore.WarmupSeed, error)
	ListWebhookEndpoints(ctx context.Context, did string) ([]*relaystore.WebhookEndpoint, error)
	MemberCountsByStatus(ctx context.Context) (int64, int64, int64, error)
	OpenProviderDeliveryHold(ctx context.Context, provider, reason, source string) (relaystore.ProviderDeliveryHold, bool, error)
	RecordOperatorAction(ctx context.Context, actor, actorSource, action, target, detail string) error
	ReleaseProviderDeliveryHold(ctx context.Context, id int64, actor, reason string) (bool, error)
	SetDomainWarmingOverride(ctx context.Context, did, domain, tier string) error
	SetMemberWarmingOverride(ctx context.Context, did, tier string) error
	Stats(ctx context.Context) (relaystore.Stats, error)
	UpdateWarmupSeedActive(ctx context.Context, email string, active bool) error
}

var _ OperatorStore = (*relaystore.Store)(nil)
