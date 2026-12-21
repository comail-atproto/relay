// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

// EnvProvider evaluates boolean flags through OpenFeature. Explicit
// environment values win over live overrides and environment targeting.
// Non-boolean evaluations return TYPE_MISMATCH and the caller’s default.

import (
	"context"
	"errors"
	"hash/fnv"
	"io/fs"
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

// providerName is the OpenFeature provider metadata name.
const providerName = "comail-env-provider"

// EnvProvider reads startup features and targeting plus an atomically
// replaced live override snapshot. Evaluation performs no network or disk I/O;
// tests can call provider methods without the process-global SDK client.
type EnvProvider struct {
	features  Features
	targeting map[string]Targeting
	// An explicit environment boolean wins over the live snapshot.
	// Loaded snapshots contain only registered dynamic flags.
	overrides atomic.Pointer[Overrides]
}

// NewEnvProvider returns a provider that resolves flags from f with no
// targeting (plain on/off gates). A nil f is safe
// (Features.Lookup is nil-safe) and resolves everything to the default.
func NewEnvProvider(f Features) *EnvProvider {
	return &EnvProvider{features: f}
}

// NewEnvProviderWithTargeting returns a provider that also applies the
// per-flag Targeting config (allowlist + percentage rollout) when a flag
// has no explicit boolean env value.
func NewEnvProviderWithTargeting(f Features, tgt map[string]Targeting) *EnvProvider {
	return &EnvProvider{features: f, targeting: tgt}
}

// Metadata identifies this provider to the OpenFeature SDK.
func (p *EnvProvider) Metadata() openfeature.Metadata {
	return openfeature.Metadata{Name: providerName}
}

// BooleanEvaluation uses an explicit environment value first, then an
// active live override, then environment targeting. A global override value
// is STATIC. Targeting tries the DID allowlist before percentage rollout;
// otherwise it returns the caller’s default. A percentage without a subject
// returns the false control value. ROLLOUT=0 does not disable an allowlisted
// DID; use an explicit false boolean to disable all subjects.
func (p *EnvProvider) BooleanEvaluation(ctx context.Context, flag string, defaultValue bool, flatCtx openfeature.FlattenedContext) openfeature.BoolResolutionDetail {
	if value, present := p.features.Lookup(flag); present {
		return boolDetail(value, openfeature.StaticReason)
	}

	key, _ := flatCtx[openfeature.TargetingKey].(string)

	if ov, ok := p.overrides.Load().get(flag, time.Now()); ok {
		if ov.Value != nil {
			return boolDetail(*ov.Value, openfeature.StaticReason)
		}
		return resolveTargeting(flag, defaultValue, key, Targeting{Rollout: derefInt(ov.Rollout), Allowlist: ov.DIDs})
	}

	return resolveTargeting(flag, defaultValue, key, p.targeting[flag])
}

func boolDetail(v bool, reason openfeature.Reason) openfeature.BoolResolutionDetail {
	return openfeature.BoolResolutionDetail{
		Value:                    v,
		ProviderResolutionDetail: openfeature.ProviderResolutionDetail{Reason: reason},
	}
}

// resolveTargeting applies a flag's targeting (allowlist > percentage >
// default) for subject key. An empty key with a rollout resolves to the
// control side; a zero-value tgt resolves to def. Shared by the env and
// override paths so both bucket identically.
func resolveTargeting(flag string, def bool, key string, tgt Targeting) openfeature.BoolResolutionDetail {
	if key != "" {
		if tgt.allows(key) {
			return boolDetail(true, openfeature.TargetingMatchReason)
		}
		if tgt.Rollout > 0 {
			return boolDetail(bucket(flag, key) < tgt.Rollout, openfeature.SplitReason)
		}
	} else if tgt.Rollout > 0 {
		return boolDetail(false, openfeature.SplitReason)
	}
	return boolDetail(def, openfeature.DefaultReason)
}

// derefInt returns *p or 0 for a nil pointer.
func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// bucket hashes flag and subject with FNV-1a into 0..99. Including the flag
// keeps equal-percentage rollouts from always selecting the same subjects.
// Relay and web use the same deterministic buckets.
func bucket(flag, targetingKey string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(flag))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(targetingKey))
	return int(h.Sum32() % 100)
}

// The provider supports only booleans. Other typed evaluations return
// TYPE_MISMATCH with the caller’s default.
func typeMismatch() openfeature.ProviderResolutionDetail {
	return openfeature.ProviderResolutionDetail{
		ResolutionError: openfeature.NewTypeMismatchResolutionError("featureflags: only boolean flags are supported"),
		Reason:          openfeature.ErrorReason,
	}
}

func (p *EnvProvider) StringEvaluation(ctx context.Context, flag string, defaultValue string, flatCtx openfeature.FlattenedContext) openfeature.StringResolutionDetail {
	return openfeature.StringResolutionDetail{Value: defaultValue, ProviderResolutionDetail: typeMismatch()}
}

func (p *EnvProvider) FloatEvaluation(ctx context.Context, flag string, defaultValue float64, flatCtx openfeature.FlattenedContext) openfeature.FloatResolutionDetail {
	return openfeature.FloatResolutionDetail{Value: defaultValue, ProviderResolutionDetail: typeMismatch()}
}

func (p *EnvProvider) IntEvaluation(ctx context.Context, flag string, defaultValue int64, flatCtx openfeature.FlattenedContext) openfeature.IntResolutionDetail {
	return openfeature.IntResolutionDetail{Value: defaultValue, ProviderResolutionDetail: typeMismatch()}
}

func (p *EnvProvider) ObjectEvaluation(ctx context.Context, flag string, defaultValue any, flatCtx openfeature.FlattenedContext) openfeature.InterfaceResolutionDetail {
	return openfeature.InterfaceResolutionDetail{Value: defaultValue, ProviderResolutionDetail: typeMismatch()}
}

// Hooks returns no provider-level hooks.
func (p *EnvProvider) Hooks() []openfeature.Hook { return nil }

// pkgClient is the package-level OpenFeature client, set by Init. It is
// process-global by design (OpenFeature's API is a singleton); tests
// that need isolation should exercise EnvProvider's methods directly or
// use a named provider/client.
var pkgClient *openfeature.Client

// pkgTargeting is loaded once by Init and shared with snapshot reporting.
var pkgTargeting map[string]Targeting

// pkgProvider is installed by Init; reloads atomically replace its override snapshot.
var pkgProvider *EnvProvider

// defaultOverrideReloadInterval is how often the watcher polls the
// overrides file. mtime/size based, so the cost is one stat per tick.
const defaultOverrideReloadInterval = 3 * time.Second

// Init registers the process-wide provider and package client once at startup.
// Registration errors are logged without aborting startup.
func Init(f Features) *openfeature.Client {
	pkgTargeting = LoadTargetingFromEnv()
	pkgProvider = NewEnvProviderWithTargeting(f, pkgTargeting)
	if err := openfeature.SetProviderAndWait(pkgProvider); err != nil {
		log.Printf("featureflags.init: provider registration failed (continuing default-off): %v", err)
	}
	pkgClient = openfeature.NewClient("comail")
	return pkgClient
}

// SetOverrides atomically swaps the provider's live-override snapshot.
// A nil receiver is a no-op (provider not built), and a nil snapshot
// clears active overrides. Safe for concurrent use with evaluations.
func (p *EnvProvider) SetOverrides(o *Overrides) {
	if p == nil {
		return
	}
	if o == nil {
		o = emptyOverrides()
	}
	p.overrides.Store(o)
}

// CurrentOverrides returns the process provider's active override snapshot
// (nil if Init hasn't run). Used by the admin viewer to show a flag's
// flipped-live state.
func CurrentOverrides() *Overrides {
	if pkgProvider == nil {
		return nil
	}
	return pkgProvider.overrides.Load()
}

// StartOverridesWatcher initially loads the relay-private file, then polls
// mtime and size until cancellation. Non-positive intervals use three seconds.
// Missing files clear overrides; malformed initial data falls back to empty,
// while later parse or stat errors retain the last successful snapshot.
// Web obtains overrides through the private API rather than reading this file.
func StartOverridesWatcher(ctx context.Context, path string, interval time.Duration) {
	startOverridesWatcher(ctx, path, interval, LoadOverridesFile)
}

func startOverridesWatcher(ctx context.Context, path string, interval time.Duration, load func(string) (*Overrides, error)) {
	provider := pkgProvider
	if provider == nil {
		log.Printf("featureflags.overrides: Init not called; watcher not started")
		return
	}
	if interval <= 0 {
		interval = defaultOverrideReloadInterval
	}

	// Initial load. A malformed file on first boot falls back to empty.
	if ov, err := LoadOverridesFile(path); err != nil {
		log.Printf("featureflags.overrides: initial load failed, using env base: %v", err)
		provider.SetOverrides(emptyOverrides())
	} else {
		provider.SetOverrides(ov)
		if n := ov.Len(); n > 0 {
			log.Printf("featureflags.overrides: loaded %d override(s) from %s", n, path)
		}
	}

	var lastMod time.Time
	var lastSize int64
	if fi, err := os.Stat(path); err == nil {
		lastMod, lastSize = fi.ModTime(), fi.Size()
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		missing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// An API write can publish a newer snapshot while the
				// watcher reads the file. Leave that snapshot in place
				// and recheck the file on the next tick.
				previous := provider.overrides.Load()
				fi, err := os.Stat(path)
				if errors.Is(err, fs.ErrNotExist) {
					if !missing && provider.overrides.CompareAndSwap(previous, emptyOverrides()) {
						lastMod, lastSize = time.Time{}, 0
						missing = true
						log.Printf("featureflags.overrides: file gone, reverted to env base")
					}
					continue
				}
				missing = false
				if err != nil {
					log.Printf("featureflags.overrides: stat error (keeping current): %v", err)
					continue
				}
				if fi.ModTime().Equal(lastMod) && fi.Size() == lastSize {
					continue
				}
				ov, err := load(path)
				if err != nil {
					log.Printf("featureflags.overrides: malformed file, keeping current snapshot: %v", err)
					continue
				}
				if !provider.overrides.CompareAndSwap(previous, ov) {
					continue
				}
				lastMod, lastSize = fi.ModTime(), fi.Size()
				log.Printf("featureflags.overrides: reloaded %d override(s)", ov.Len())
			}
		}
	}()
}

// Client returns the package OpenFeature client, or nil if Init has not
// run. Callers should prefer Enabled / EnabledDetails.
func Client() *openfeature.Client { return pkgClient }

// TargetingConfig returns the per-flag targeting config loaded by Init
// (nil before Init runs). Operator views pass this to Snapshot so every
// operator surface reflects the config the provider evaluates against.
func TargetingConfig() map[string]Targeting { return pkgTargeting }

// EnabledDetails returns the value, OpenFeature details and evaluation error.
// Before Init, it returns false with empty details and no error.
func EnabledDetails(ctx context.Context, key string, ec openfeature.EvaluationContext) (bool, openfeature.BooleanEvaluationDetails, error) {
	c := pkgClient
	if c == nil {
		return false, openfeature.BooleanEvaluationDetails{}, nil
	}
	det, err := c.BooleanValueDetails(ctx, key, false, ec)
	return det.Value, det, err
}

// Enabled wraps EnabledDetails for callers that only need the boolean.
// It logs if EnabledDetails returns an error or an ERROR resolution reason,
// then returns the evaluated value.
func Enabled(ctx context.Context, key string, ec openfeature.EvaluationContext) bool {
	v, det, err := EnabledDetails(ctx, key, ec)
	if err != nil || det.Reason == openfeature.ErrorReason {
		log.Printf("featureflags.enabled: eval issue key=%s reason=%s err=%v", key, det.Reason, err)
	}
	return v
}

// ApplicationBounceOwnersManage reports whether the operator's current
// control leaves reporting choices to account owners.
func ApplicationBounceOwnersManage() bool {
	p := pkgProvider
	if p == nil {
		return false
	}
	if _, forced := p.features.Lookup(ApplicationBounces); forced {
		return false
	}
	control, ok := p.overrides.Load().get(ApplicationBounces, time.Now())
	return ok && control.Value == nil && control.Rollout != nil && *control.Rollout == 0
}

// On evaluates without a subject DID, including live override precedence.
// Use OnFor when the caller has an authenticated subject to target.
func On(ctx context.Context, key string) bool {
	return Enabled(ctx, key, openfeature.EvaluationContext{})
}

// OnFor evaluates using did as the targeting key. An empty DID calls On
// and receives its subjectless value; callers enforce authentication separately.
func OnFor(ctx context.Context, key, did string) bool {
	if did == "" {
		return On(ctx, key)
	}
	return Enabled(ctx, key, openfeature.NewEvaluationContext(did, nil))
}

// OnForDIDOnly requires an explicit DID match. Global environment booleans
// and percentage cohorts cannot widen access to an invited-only surface.
func OnForDIDOnly(ctx context.Context, key, did string) bool {
	if did == "" || !IsDIDOnly(key) {
		return false
	}
	value, details, err := EnabledDetails(ctx, key, openfeature.NewEvaluationContext(did, nil))
	return err == nil && value && details.Reason == openfeature.TargetingMatchReason
}
