// SPDX-License-Identifier: AGPL-3.0-or-later

// Package featureflags shares environment parsing, registered flags and
// resolved snapshots between the relay and web executables. Snapshots retain
// the difference between an explicitly false value and an unset variable.
package featureflags

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvPrefix is the exact prefix every feature-flag env var must carry.
const EnvPrefix = "ATMOS_FEATURE_"

// ROLLOUT and DIDS suffixes carry targeting configuration, not booleans.
// The boolean parser skips them; logical flag names must not use these suffixes.
const (
	suffixRollout = "_rollout"
	suffixDIDs    = "_dids"
)

// Use OpenFeature reason values without importing the SDK into wire types.
const (
	reasonStatic  = "STATIC"
	reasonSplit   = "SPLIT"
	reasonDefault = "DEFAULT"
)

// ApplicationBounces opts members into application delivery-status reports.
// Both producer and guarded reader evaluate it live per DID. Default off.
const ApplicationBounces = "application_bounces"

// ApplicationBouncePreferences opens preference writes after all sending and
// rollback releases can enforce the stored choices.
const ApplicationBouncePreferences = "application_bounce_preferences"

// MarqueDNSOperations keeps DNS mutations limited to explicitly invited DIDs.
const MarqueDNSOperations = "marque_dns_operations"

// Features stores lowercase flag keys parsed from ATMOS_FEATURE_<NAME>
// values at startup with strconv.ParseBool. Nil maps behave as all-unset.
type Features map[string]bool

// IsEnabled returns the stored value. Nil maps and missing keys return false.
func (f Features) IsEnabled(name string) bool {
	if f == nil {
		return false
	}
	return f[name]
}

// Lookup distinguishes an explicitly false value from an unset flag.
func (f Features) Lookup(name string) (value bool, present bool) {
	if f == nil {
		return false, false
	}
	value, present = f[name]
	return value, present
}

// LoadFromEnv scans os.Environ() and returns a Features map populated
// from every ATMOS_FEATURE_<NAME>=<bool> entry it finds.
func LoadFromEnv() Features {
	return ParseFromSlice(os.Environ())
}

// ParseFromSlice accepts the exact EnvPrefix and a non-empty logical key.
// Invalid boolean values remain present with value false. Reserved targeting
// suffixes are skipped. The result is non-nil even when no entries match.
func ParseFromSlice(entries []string) Features {
	f := make(Features)
	for _, entry := range entries {
		eq := strings.IndexByte(entry, '=')
		if eq < 0 {
			continue
		}
		key, value := entry[:eq], entry[eq+1:]
		if !strings.HasPrefix(key, EnvPrefix) {
			continue
		}
		suffix := key[len(EnvPrefix):]
		if suffix == "" {
			continue
		}
		name := strings.ToLower(suffix)
		// Reserved targeting suffixes are not boolean flags.
		if strings.HasSuffix(name, suffixRollout) || strings.HasSuffix(name, suffixDIDs) {
			continue
		}
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			f[name] = false
			continue
		}
		f[name] = parsed
	}
	return f
}

// Targeting comes from ATMOS_FEATURE_<NAME>_ROLLOUT and _DIDS. An explicit
// boolean environment value takes precedence over both. Zero targeting
// means no allowlist or percentage cohort.
type Targeting struct {
	Rollout   int      // percentage 0..100; 0 = no percentage cohort
	Allowlist []string // subject DIDs that are always-on (targeting match)
}

// HasRollout reports whether any targeting is configured (a non-zero
// percentage or a non-empty allowlist). Used by the viewer to decide
// whether to render a flag as a rollout rather than a flat on/off.
func (t Targeting) HasRollout() bool {
	return t.Rollout > 0 || len(t.Allowlist) > 0
}

// allows reports whether did is in the allowlist.
func (t Targeting) allows(did string) bool {
	for _, a := range t.Allowlist {
		if a == did {
			return true
		}
	}
	return false
}

// LoadTargetingFromEnv reads per-flag targeting config from os.Environ().
func LoadTargetingFromEnv() map[string]Targeting {
	return ParseTargetingFromSlice(os.Environ())
}

// ParseTargetingFromSlice reads reserved ROLLOUT and DIDS variables.
// Percentages clamp to 0..100, invalid percentages become zero and blank DID
// entries are dropped. Keys use the lowercase flag name without the suffix.
func ParseTargetingFromSlice(entries []string) map[string]Targeting {
	out := make(map[string]Targeting)
	for _, entry := range entries {
		eq := strings.IndexByte(entry, '=')
		if eq < 0 {
			continue
		}
		key, value := entry[:eq], entry[eq+1:]
		if !strings.HasPrefix(key, EnvPrefix) {
			continue
		}
		name := strings.ToLower(key[len(EnvPrefix):])
		switch {
		case strings.HasSuffix(name, suffixRollout):
			flag := strings.TrimSuffix(name, suffixRollout)
			if flag == "" {
				continue
			}
			pct, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				pct = 0
			}
			if pct < 0 {
				pct = 0
			}
			if pct > 100 {
				pct = 100
			}
			t := out[flag]
			t.Rollout = pct
			out[flag] = t
		case strings.HasSuffix(name, suffixDIDs):
			flag := strings.TrimSuffix(name, suffixDIDs)
			if flag == "" {
				continue
			}
			var dids []string
			for _, d := range strings.Split(value, ",") {
				if d = strings.TrimSpace(d); d != "" {
					dids = append(dids, d)
				}
			}
			t := out[flag]
			t.Allowlist = dids
			out[flag] = t
		}
	}
	return out
}

// Binary identifies a flag consumer. Snapshots omit flags it does not consume.
type Binary string

const (
	BinaryRelay Binary = "relay"
	BinaryWeb   Binary = "web"
)

// Flag is one canonical, enumerable feature flag.
type Flag struct {
	Key         string   // lowercase logical name / map key
	EnvVar      string   // the ATMOS_FEATURE_* env var that sets it
	Description string   // one line: what turning it on does
	Binaries    []Binary // which binaries read this flag
	// Dynamic permits live overrides. Unknown and non-dynamic keys are dropped
	// when loading overrides. Mark a flag dynamic only when its runtime behavior
	// reads live values; bootstrap state such as schema installation is separate.
	Dynamic bool
	// DIDOnly marks a dynamic flag that must never be enabled globally or by
	// percentage from the live operator controls. It may still be disabled,
	// cleared back to its bootstrap targeting, or enabled for an explicit DID
	// allowlist. This is for security-sensitive dogfood where an accidental
	// broad rollout would cross a product trust boundary.
	DIDOnly bool
}

// ConsumedBy reports whether bin reads this flag.
func (fl Flag) ConsumedBy(bin Binary) bool {
	for _, b := range fl.Binaries {
		if b == bin {
			return true
		}
	}
	return false
}

// IsDynamic reports whether key names a registered flag marked Dynamic
// (overridable at runtime). Unknown keys are not dynamic.
func IsDynamic(key string) bool {
	for _, fl := range Registry {
		if fl.Key == key {
			return fl.Dynamic
		}
	}
	return false
}

// IsDIDOnly reports whether key is restricted to explicit DID targeting in
// the live operator controls. Unknown keys are not DID-only.
func IsDIDOnly(key string) bool {
	for _, fl := range Registry {
		if fl.Key == key {
			return fl.DIDOnly
		}
	}
	return false
}

// Registry enumerates known flags and their consumers for runtime validation and admin reporting.
// EnvVar must use EnvPrefix and lowercase to Key after the prefix is removed.
var Registry = []Flag{
	{
		Key:         MarqueDNSOperations,
		EnvVar:      EnvPrefix + "MARQUE_DNS_OPERATIONS",
		Description: "Publish narrowly validated DNS records to owned domains through OAuth-bound compare-and-swap updates. Live controls permit explicit DIDs only; uninvited members receive 404.",
		Binaries:    []Binary{BinaryRelay}, Dynamic: true, DIDOnly: true,
	},
	{
		Key:         ApplicationBounces,
		EnvVar:      EnvPrefix + "APPLICATION_BOUNCES",
		Description: "Return delivery-status reports to member-owned application routes; off by default and evaluated per DID with ownership and route validation.",
		Binaries:    []Binary{BinaryRelay},
		Dynamic:     true,
	},
	{
		Key:         ApplicationBouncePreferences,
		EnvVar:      EnvPrefix + "APPLICATION_BOUNCE_PREFERENCES",
		Description: "Allow account-level bounce reporting preferences after current and rollback workers support them.",
		Binaries:    []Binary{BinaryRelay},
		Dynamic:     true,
	},
}

// RolloutInfo lets reports compare targeting configuration across binaries.
// A base boolean alone does not describe a per-DID rollout.
type RolloutInfo struct {
	Percent        int      `json:"percent"`                  // 0..100
	AllowlistCount int      `json:"allowlist_count"`          // number of pinned DIDs
	AllowlistDIDs  []string `json:"allowlist_dids,omitempty"` // explicit DID targets for inspection
}

// Resolution is one flag's resolved state in one binary. Value/Present are
// the BASE resolution (no targeting context); Reason and Rollout describe
// how that base was reached and any targeting config.
type Resolution struct {
	Key     string `json:"key"`
	Value   bool   `json:"value"`   // the effective on/off value (base, empty context)
	Present bool   `json:"present"` // was the plain boolean env var set at all?
	// Reason is the OpenFeature resolution reason for the base value:
	// STATIC (explicit env bool), SPLIT (rollout cohort, control side),
	// or DEFAULT (nothing set). Omitted when empty for wire-compat.
	Reason string `json:"reason,omitempty"`
	// Rollout is the targeting config (percent + allowlist size) when the
	// flag is ramped; nil for a plain on/off gate.
	Rollout *RolloutInfo `json:"rollout,omitempty"`
	// Override identifies a resolution supplied by an active live override
	// rather than environment configuration.
	Override bool `json:"override,omitempty"`
}

// Snapshot reports base values for flags consumed by bin without targeting.
// Use SnapshotWithTargeting when the report must include rollout configuration.
func Snapshot(bin Binary, f Features) []Resolution {
	return SnapshotWithTargeting(bin, f, nil)
}

// SnapshotWithTargeting reports consumed flags without a subject DID.
// Explicit environment values win; targeting reports its configuration with
// a false base value. A nil targeting map means no targeting.
func SnapshotWithTargeting(bin Binary, f Features, tgt map[string]Targeting) []Resolution {
	var out []Resolution
	for _, fl := range Registry {
		if !fl.ConsumedBy(bin) {
			continue
		}
		value, present := f.Lookup(fl.Key)
		res := Resolution{Key: fl.Key, Value: value, Present: present}
		switch {
		case present:
			res.Reason = reasonStatic
		case tgt[fl.Key].HasRollout():
			// Keep targeting visible even though a subjectless base value is false.
			t := tgt[fl.Key]
			res.Reason = reasonSplit
			res.Rollout = &RolloutInfo{Percent: t.Rollout, AllowlistCount: len(t.Allowlist), AllowlistDIDs: t.Allowlist}
		default:
			res.Reason = reasonDefault
		}
		out = append(out, res)
	}
	return out
}

// SnapshotResolved overlays active live overrides on the base snapshot.
// Explicit environment values still win. Nil overrides leave it unchanged.
func SnapshotResolved(bin Binary, f Features, tgt map[string]Targeting, ov *Overrides) []Resolution {
	return SnapshotResolvedAt(bin, f, tgt, ov, time.Now())
}

// SnapshotResolvedAt evaluates override expiry using the supplied time.
func SnapshotResolvedAt(bin Binary, f Features, tgt map[string]Targeting, ov *Overrides, now time.Time) []Resolution {
	out := SnapshotWithTargeting(bin, f, tgt)
	if ov == nil {
		return out
	}
	for i := range out {
		r := &out[i]
		if r.Present {
			continue // explicit env bool wins over any override
		}
		o, active := ov.get(r.Key, now)
		if !active {
			continue
		}
		r.Override = true
		if o.Value != nil {
			r.Value = *o.Value
			r.Reason = reasonStatic
			r.Rollout = nil
		} else {
			// Override supplies a ramp: base/control value is off, surface
			// the override's rollout config.
			r.Value = false
			r.Reason = reasonSplit
			r.Rollout = &RolloutInfo{Percent: derefInt(o.Rollout), AllowlistCount: len(o.DIDs), AllowlistDIDs: o.DIDs}
		}
	}
	return out
}

// OverridesFromMap constructs an *Overrides directly from a map. Used by tests
// that need to inject a known override set without going through ParseOverrides.
// No validation is performed; the caller is responsible for valid entries.
func OverridesFromMap(m map[string]Override) *Overrides {
	byKey := make(map[string]Override, len(m))
	for k, v := range m {
		byKey[k] = v
	}
	return &Overrides{byKey: byKey}
}

// Report carries web's resolved flag snapshot to the relay's private admin
// API at startup and periodically. The relay caches it in memory alongside
// its own snapshot; it cannot read the web process's environment.
type Report struct {
	Binary      Binary       `json:"binary"`
	Resolutions []Resolution `json:"resolutions"`
	ReportedAt  time.Time    `json:"reported_at"`
	Version     string       `json:"version"` // buildinfo.Short() of the reporter
}
