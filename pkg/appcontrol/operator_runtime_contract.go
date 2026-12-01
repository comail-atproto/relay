// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// WarmupRuntimeStatus describes the one scheduler and sender owned by relay.
// The UI never creates a second sender or changes the scheduler's state files.
type WarmupRuntimeStatus struct {
	SenderEnabled    bool
	SchedulerEnabled bool
	Paused           bool
	SeedCount        int
	OwnedDomains     []string
	Interval         time.Duration
	LastBatch        time.Time
}

// OperatorRuntime contains effects that need the running relay process.
type OperatorRuntime interface {
	GetSentinelEnabled(ctx context.Context) (bool, error)
	SetSentinelOverride(ctx context.Context, override *relaystore.SentinelOverride, reason, actor string, now time.Time) (int64, error)
	EscalateSentinel(ctx context.Context, did, tier, reason, actor string) (SentinelEscalation, error)
	UnblockSentinel(ctx context.Context, did, actor string) (SentinelUnblock, error)
	// Optional: older authorities cannot review false positives.
	ReviewSentinelAlert(ctx context.Context, did string, alertID int64, reason, actor string) (relaystore.SentinelReviewResult, error)

	GetFlagDefinitions(ctx context.Context) ([]FlagDefinition, error)
	GetFlagsState(ctx context.Context) (FlagsState, error)
	ApplyFlagOverride(ctx context.Context, input FlagOverrideRequest, actor string) (FlagMutationResult, error)
	QueueDepth(ctx context.Context) (int, error)
	ProviderHeldDepth(ctx context.Context, provider string) (int, error)
	QueryLabels(ctx context.Context, did string) ([]string, error)
	QueryLabelsWithStatus(ctx context.Context, did string) ([]relay.LabelWithStatus, error)
	FireMemberWelcome(ctx context.Context, domain, contactEmail string) error
	NotifyStateChange(ctx context.Context, kind, did, reason string) error
	SendWarmup(ctx context.Context, did string) (*relay.WarmupResult, error)
	SendOperatorBatch(ctx context.Context) (*relay.WarmupResult, error)
	WarmupStatus(ctx context.Context) (WarmupRuntimeStatus, error)
	SetWarmupPaused(ctx context.Context, paused bool) error
	FireTestPage(ctx context.Context) (string, error)
}

type FlagAuditEntry struct {
	Timestamp  time.Time              `json:"ts"`
	RemoteAddr string                 `json:"remote_addr"`
	Action     string                 `json:"action"` // "set" | "member_add" | "member_remove" | "delete" | "clear"
	Key        string                 `json:"key,omitempty"`
	Reason     string                 `json:"reason"`
	TTL        string                 `json:"ttl,omitempty"`      // operator-chosen lifetime label, e.g. "24h", "7d", "30d", "until-cleared"
	Subjects   []string               `json:"subjects,omitempty"` // DIDs added/removed by an individual member mutation
	Before     *featureflags.Override `json:"before,omitempty"`
	After      *featureflags.Override `json:"after,omitempty"`
}

type FlagReport struct {
	Report     featureflags.Report
	ReceivedAt time.Time
}
type FlagsState struct {
	Overrides  map[string]featureflags.Override
	Relay      []featureflags.Resolution
	Reports    []FlagReport
	Audit      []FlagAuditEntry
	AuditError string
}
type FlagOverrideRequest struct{ Key, Action, Reason, TTL, Rollout, DIDs string }
type FlagMutationResult struct {
	Status  int
	Message string
}
type OperatorFlags interface {
	GetFlagsState(ctx context.Context) (FlagsState, error)
	ApplyFlagOverride(ctx context.Context, input FlagOverrideRequest, actor string) (FlagMutationResult, error)
}

type SentinelEscalation struct {
	DID       string    `json:"did"`
	PriorTier string    `json:"priorTier"`
	NewTier   string    `json:"newTier"`
	AlertID   int64     `json:"alertId"`
	ActedAt   time.Time `json:"actedAt"`
	ActedBy   string    `json:"actedBy"`
}

type SentinelUnblock struct {
	DID         string    `json:"did"`
	PriorState  string    `json:"priorState"`
	PriorReason string    `json:"priorReason,omitempty"`
	Rule        string    `json:"rule,omitempty"`
	AuditID     int64     `json:"auditId,omitempty"`
	ActedAt     time.Time `json:"actedAt"`
	ActedBy     string    `json:"actedBy"`
}

type OperatorSentinel interface {
	GetSentinelEnabled(ctx context.Context) (bool, error)
	SetSentinelOverride(ctx context.Context, override *relaystore.SentinelOverride, reason, actor string, now time.Time) (int64, error)
	EscalateSentinel(ctx context.Context, did, tier, reason, actor string) (SentinelEscalation, error)
	UnblockSentinel(ctx context.Context, did, actor string) (SentinelUnblock, error)
}

// FlagDefinition is policy metadata owned by the serving authority.
type FlagDefinition struct {
	Key, EnvVar, Description string
	Dynamic, DIDOnly         bool
	Binaries                 []string
}
