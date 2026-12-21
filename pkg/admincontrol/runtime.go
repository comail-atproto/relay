// SPDX-License-Identifier: AGPL-3.0-or-later

// Package admincontrol adapts relay's running components to its private
// application APIs. It never starts a second queue, sender, or scheduler.
package admincontrol

import (
	"context"
	"errors"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

type RuntimeOptions struct {
	Store             *relaystore.Store
	API               *admin.API
	Queue             *relay.Queue
	Labels            *relay.LabelChecker
	Warmup            *relay.WarmupSender
	WarmupDomains     []string
	Warmer            *relay.OwnedDomainsWarmer
	Flags             appcontrol.OperatorFlags
	Sentinel          *sentinel.Engine
	Osprey            *relay.OspreyEnforcer
	OspreyReviewToken string
	OspreyPolicy      func(context.Context, string) (*relay.LabelPolicy, error)
	SendingGates      func(context.Context, string, *relay.LabelPolicy) (map[string][]appcontrol.SendingGate, error)
}

type Runtime struct {
	options RuntimeOptions
}

var _ appcontrol.OperatorRuntime = (*Runtime)(nil)
var _ appcontrol.OperatorWarmupRuntime = (*Runtime)(nil)

func NewRuntime(options RuntimeOptions) *Runtime { return &Runtime{options: options} }

func (r *Runtime) QueueDepth(context.Context) (int, error) {
	if r.options.Queue == nil {
		return 0, nil
	}
	return r.options.Queue.Depth(), nil
}

func (r *Runtime) ProviderHeldDepth(_ context.Context, provider string) (int, error) {
	if r.options.Queue == nil {
		return 0, nil
	}
	return r.options.Queue.HeldDepth(provider), nil
}

func (r *Runtime) QueryLabels(ctx context.Context, did string) ([]string, error) {
	if r.options.Labels == nil {
		return nil, nil
	}
	return r.options.Labels.QueryLabels(ctx, did)
}

func (r *Runtime) QueryLabelsWithStatus(ctx context.Context, did string) ([]relay.LabelWithStatus, error) {
	if r.options.Labels == nil {
		return nil, nil
	}
	return r.options.Labels.QueryLabelsWithStatus(ctx, did)
}

func (r *Runtime) FireMemberWelcome(ctx context.Context, domain, contactEmail string) error {
	if r.options.API == nil {
		return appcontrol.ErrUnavailable
	}
	r.options.API.FireMemberWelcome(ctx, domain, contactEmail)
	return nil
}

func (r *Runtime) NotifyStateChange(_ context.Context, kind, did, reason string) error {
	if r.options.API == nil {
		return appcontrol.ErrUnavailable
	}
	switch kind {
	case "member_approved", "member_suspended", "member_reactivated", "member_deleted":
	default:
		return appcontrol.ErrInvalid
	}
	r.options.API.NotifyStateChange(kind, did, reason)
	return nil
}

func (r *Runtime) SendWarmup(ctx context.Context, did string) (*relay.WarmupResult, error) {
	if r.options.API == nil {
		return nil, appcontrol.ErrUnavailable
	}
	return r.options.API.SendWarmup(ctx, did)
}

func (r *Runtime) ListMemberWarmupDomains(ctx context.Context, did string) ([]string, error) {
	if !didpkg.Valid(did) {
		return nil, appcontrol.ErrInvalid
	}
	if r.options.Warmup == nil {
		return nil, appcontrol.ErrUnsupported
	}
	return r.options.Warmup.ListMemberWarmupDomains(ctx, did)
}

func (r *Runtime) SendWarmupForDomain(ctx context.Context, did, domain string) (*relay.WarmupResult, error) {
	if !didpkg.Valid(did) {
		return nil, appcontrol.ErrInvalid
	}
	if r.options.Warmup == nil {
		return nil, appcontrol.ErrUnsupported
	}
	result, err := r.options.Warmup.SendBatchForDomain(ctx, did, domain)
	switch {
	case errors.Is(err, relay.ErrWarmupDomainNotOwned):
		return nil, appcontrol.ErrForbidden
	case errors.Is(err, relay.ErrWarmupDomainIneligible):
		return nil, appcontrol.ErrConflict
	default:
		return result, err
	}
}

func (r *Runtime) SendOperatorBatch(ctx context.Context) (*relay.WarmupResult, error) {
	if r.options.Warmup == nil {
		return nil, appcontrol.ErrUnsupported
	}
	return r.options.Warmup.SendOperatorBatch(ctx)
}

func (r *Runtime) WarmupStatus(context.Context) (appcontrol.WarmupRuntimeStatus, error) {
	status := appcontrol.WarmupRuntimeStatus{SenderEnabled: r.options.Warmup != nil, OwnedDomains: append([]string(nil), r.options.WarmupDomains...)}
	if r.options.Warmup != nil {
		status.SeedCount = r.options.Warmup.SeedCount()
	}
	if warmer := r.options.Warmer; warmer != nil {
		status.Interval = warmer.BatchInterval()
		status.LastBatch, _ = warmer.LastBatchSent()
		if scheduler := warmer.PauseControl(); scheduler != nil {
			status.SchedulerEnabled = true
			status.Paused = scheduler.IsPaused()
		}
	}
	return status, nil
}

func (r *Runtime) SetWarmupPaused(ctx context.Context, paused bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.options.Warmer == nil || r.options.Warmer.PauseControl() == nil {
		return appcontrol.ErrUnsupported
	}
	scheduler := r.options.Warmer.PauseControl()
	if paused {
		scheduler.Pause()
	} else {
		scheduler.Resume()
	}
	return nil
}

func (r *Runtime) FireTestPage(ctx context.Context) (string, error) {
	if r.options.API == nil {
		return "", appcontrol.ErrUnavailable
	}
	return r.options.API.FireTestPage(ctx)
}

func (r *Runtime) GetFlagsState(ctx context.Context) (appcontrol.FlagsState, error) {
	if r.options.Flags == nil {
		return appcontrol.FlagsState{}, appcontrol.ErrUnsupported
	}
	return r.options.Flags.GetFlagsState(ctx)
}
func (r *Runtime) ApplyFlagOverride(ctx context.Context, input appcontrol.FlagOverrideRequest, actor string) (appcontrol.FlagMutationResult, error) {
	if r.options.Flags == nil {
		return appcontrol.FlagMutationResult{}, appcontrol.ErrUnsupported
	}
	return r.options.Flags.ApplyFlagOverride(ctx, input, actor)
}

func (r *Runtime) GetFlagDefinitions(ctx context.Context) ([]appcontrol.FlagDefinition, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	definitions := make([]appcontrol.FlagDefinition, 0)
	for _, flag := range featureflags.Registry {
		if !flag.ConsumedBy(featureflags.BinaryRelay) && !flag.ConsumedBy(featureflags.BinaryWeb) {
			continue
		}
		definition := appcontrol.FlagDefinition{Key: flag.Key, EnvVar: flag.EnvVar, Description: flag.Description, Dynamic: flag.Dynamic, DIDOnly: flag.DIDOnly}
		for _, binary := range flag.Binaries {
			definition.Binaries = append(definition.Binaries, string(binary))
		}
		definitions = append(definitions, definition)
	}
	return definitions, nil
}
