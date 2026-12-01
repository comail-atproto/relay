// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

// The relay keeps the override file and audit state. The independently
// deployed operator receives data and owns all rendering.
type flagsControl struct {
	overridesPath, auditPath string
	snapshot                 func() []featureflags.Resolution
	limiter                  overrideWriteLimiter
}

func (c *flagsControl) GetFlagsState(ctx context.Context) (appcontrol.FlagsState, error) {
	if err := ctx.Err(); err != nil {
		return appcontrol.FlagsState{}, err
	}
	state := appcontrol.FlagsState{Overrides: featureflags.CurrentOverrides().SnapshotMap(), Relay: c.snapshot()}
	state.Audit, state.AuditError = readFlagAuditEntries(c.auditPath, flagAuditHistoryLimit)
	for key := range state.Overrides {
		if !relayFlagKey(key) {
			delete(state.Overrides, key)
		}
	}
	audit := state.Audit[:0]
	for _, entry := range state.Audit {
		if relayFlagKey(entry.Key) || (entry.Key == "" && entry.Action == "clear") {
			audit = append(audit, entry)
		}
	}
	state.Audit = audit
	return state, nil
}

func (c *flagsControl) ApplyFlagOverride(ctx context.Context, input appcontrol.FlagOverrideRequest, actor string) (appcontrol.FlagMutationResult, error) {
	if err := ctx.Err(); err != nil {
		return appcontrol.FlagMutationResult{}, err
	}
	if !relayFlagKey(input.Key) {
		return appcontrol.FlagMutationResult{Status: http.StatusBadRequest}, nil
	}
	return applyFlagOverride(c.overridesPath, c.auditPath, c.snapshot, &c.limiter, input, actor), nil
}

// relayFlagKey bounds live policy writes to definitions owned by this process.
func relayFlagKey(key string) bool {
	for _, definition := range featureflags.Registry {
		if definition.Key != key {
			continue
		}
		for _, binary := range definition.Binaries {
			if binary == featureflags.BinaryRelay || binary == featureflags.BinaryWeb {
				return true
			}
		}
	}
	return false
}
