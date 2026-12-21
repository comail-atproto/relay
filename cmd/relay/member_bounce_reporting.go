// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type memberBounceReporting struct {
	store         *relaystore.Store
	features      featureflags.Features
	overridesPath string
	auditPath     string
	limiter       overrideWriteLimiter
}

func newMemberBounceReporting(store *relaystore.Store, stateDir string, features featureflags.Features) *memberBounceReporting {
	return &memberBounceReporting{store: store, features: features, overridesPath: filepath.Join(stateDir, flagOverridesFilename), auditPath: filepath.Join(stateDir, flagOverridesAuditFilename)}
}

func (s *memberBounceReporting) GetBounceReporting(ctx context.Context, did string) (*relaystore.BounceReportingStatus, error) {
	member, err := s.store.GetMember(ctx, did)
	if err != nil {
		return nil, err
	}
	if member == nil {
		return nil, relaystore.ErrMemberNotFound
	}
	result := &relaystore.BounceReportingStatus{Destinations: []relaystore.BounceReportingDestination{}}
	control, err := s.ownerControl()
	if err != nil {
		return nil, err
	}
	enabled, preference, err := relay.ApplicationBounceDecision(ctx, s.store, did)
	if err != nil {
		return nil, err
	}
	result.Enabled = enabled
	result.CanManage = control != nil && member.Status == relaystore.StatusActive && member.EmailVerified
	if control != nil {
		result.OptedIn = slices.Contains(control.DIDs, did)
		result.CanDisable = result.OptedIn
		if !control.ExpiresAt.IsZero() {
			result.ExpiresAt = control.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	if !result.CanManage {
		result.Reason = "Finish account and incoming-mail setup before enabling application reports."
	}
	if control == nil {
		result.Reason = "Application reporting is controlled by your operator."
	}
	for _, resolution := range featureflags.SnapshotResolved(featureflags.BinaryRelay, s.features, featureflags.TargetingConfig(), featureflags.CurrentOverrides()) {
		if resolution.Key == featureflags.ApplicationBounces && (resolution.Present || resolution.Override && resolution.Rollout == nil || resolution.Rollout != nil && resolution.Rollout.Percent != 0) {
			result.CanManage = false
			result.Reason = "Application reporting is controlled by your operator."
		}
	}
	if preference != nil {
		result.OptedIn = preference.Enabled
		result.CanDisable = preference.Enabled
		if !featureflags.On(ctx, featureflags.ApplicationBouncePreferences) {
			result.CanManage = false
			result.Reason = "Application reporting is controlled by your operator."
		}
	}
	routes, err := s.store.ListInboundRoutesByMember(ctx, did)
	if err != nil {
		return nil, err
	}
	domains, err := s.store.ListMemberDomains(ctx, did)
	if err != nil {
		return nil, err
	}
	owned := map[string]bool{}
	for _, domain := range domains {
		if domain.DKIMSelector != "" && len(domain.DKIMRSAPriv) != 0 {
			owned[domain.Domain] = true
		}
	}
	for _, route := range routes {
		if !route.Enabled || !route.RevokedAt.IsZero() || !owned[route.MatchDomain] {
			continue
		}
		_, aliasFound, err := s.store.ResolveAlias(ctx, route.MatchLocalpart, route.MatchDomain)
		if err != nil {
			return nil, err
		}
		if aliasFound {
			continue
		}
		endpoint, err := s.store.GetInboundWebhookEndpoint(ctx, route.WebhookEndpointID, did)
		if errors.Is(err, relaystore.ErrInboundWebhookEndpointNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !endpoint.DisabledAt.IsZero() {
			continue
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			continue
		}
		// Query strings and fragments may contain credentials. They are not
		// needed to identify the reporting destination on an account screen.
		u.RawQuery, u.Fragment = "", ""
		result.Destinations = append(result.Destinations, relaystore.BounceReportingDestination{Domain: route.MatchDomain, Match: route.MatchLocalpart, URL: u.String()})
	}
	result.Configured = len(result.Destinations) != 0
	result.LatestReport, err = s.store.LatestApplicationBounceDelivery(ctx, did)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *memberBounceReporting) ownerControl() (*featureflags.Override, error) {
	overrides, err := featureflags.LoadOverridesFile(s.overridesPath)
	if err != nil {
		return nil, err
	}
	control, ok := overrides.SnapshotMap()[featureflags.ApplicationBounces]
	// An explicit zero rollout opens owner controls only after the operator has
	// qualified current and rollback readers. Missing or expired controls close it.
	if !ok || control.Value != nil || control.Rollout == nil || *control.Rollout != 0 || !control.ExpiresAt.IsZero() && !time.Now().Before(control.ExpiresAt) {
		return nil, nil
	}
	return &control, nil
}

func (s *memberBounceReporting) SetBounceReporting(ctx context.Context, did string, enabled bool) (*relaystore.BounceReportingStatus, error) {
	unlock, err := s.store.LockApplicationBounceReporting(ctx, did)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Share the operator writer lock. Re-read policy inside it so a concurrent
	// operator restriction cannot be overwritten by an account request.
	overrideWriteMu.Lock()
	defer overrideWriteMu.Unlock()
	state, err := s.GetBounceReporting(ctx, did)
	if err != nil {
		return nil, err
	}
	if enabled && !state.CanManage || !enabled && !state.CanDisable && !state.CanManage {
		return nil, admin.ErrBounceReportingRestricted
	}
	if enabled && !state.Configured {
		return nil, admin.ErrBounceReportingUnconfigured
	}
	preference, err := s.store.GetApplicationBouncePreference(ctx, did)
	if err != nil {
		return nil, err
	}
	if preference != nil || featureflags.On(ctx, featureflags.ApplicationBouncePreferences) {
		if state.OptedIn == enabled {
			return state, nil
		}
		if err := s.store.SetApplicationBouncePreference(ctx, did, enabled); err != nil {
			return nil, err
		}
		return s.GetBounceReporting(ctx, did)
	}
	before, err := s.ownerControl()
	if err != nil {
		return nil, err
	}
	if before == nil {
		return nil, admin.ErrBounceReportingRestricted
	}
	dids := append([]string(nil), before.DIDs...)
	present := slices.Contains(dids, did)
	if present == enabled {
		return state, nil
	}
	if enabled && len(dids) >= featureflags.MaxAllowlistPerFlag {
		return nil, admin.ErrBounceReportingRolloutFull
	}
	// All accounts share this bound because writes replace the same control file.
	if !s.limiter.allow() {
		return nil, admin.ErrBounceReportingRateLimited
	}
	if enabled {
		dids = append(dids, did)
	} else {
		dids = slices.DeleteFunc(dids, func(value string) bool { return value == did })
	}
	after := *before
	after.DIDs = dids
	if err := featureflags.ValidateOverride(featureflags.ApplicationBounces, after); err != nil {
		return nil, err
	}
	action := string(overrideDIDRemove)
	if enabled {
		action = string(overrideDIDAdd)
	}
	if err := appendAudit(s.auditPath, auditEntry{Timestamp: time.Now().UTC(), Action: action, Key: featureflags.ApplicationBounces, Reason: "Account owner changed application bounce reporting.", Subjects: []string{did}, Before: before, After: &after}); err != nil {
		return nil, err
	}
	if err := featureflags.WriteSingleOverride(s.overridesPath, featureflags.ApplicationBounces, after); err != nil {
		return nil, err
	}
	applyOverridesNow(s.overridesPath)
	return s.GetBounceReporting(ctx, did)
}
