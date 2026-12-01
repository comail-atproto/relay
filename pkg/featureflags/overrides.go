// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

// Relay stores live overrides in its private JSON file; web pulls snapshots
// through the private API. Explicit environment booleans take precedence.
// The loader drops unknown and non-dynamic keys, including retired flags.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// Override supplies a global Value or targeted Rollout/DIDs. Value takes
// precedence when both are present. No directives means inactive. Zero
// ExpiresAt means persistent until cleared; finite expiry is opt-in.
type Override struct {
	Value     *bool     `json:"value,omitempty"`
	Rollout   *int      `json:"rollout,omitempty"`
	DIDs      []string  `json:"dids,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// effective reports whether the override carries any directive at all.
func (o Override) effective() bool {
	return o.Value != nil || o.Rollout != nil || len(o.DIDs) > 0
}

// Effective reports whether the override supplies any directive.
func (o Override) Effective() bool { return o.effective() }

// activeAt reports whether the override applies at instant now: it must
// carry a directive and not be expired.
func (o Override) activeAt(now time.Time) bool {
	if !o.effective() {
		return false
	}
	return o.ExpiresAt.IsZero() || now.Before(o.ExpiresAt)
}

// Overrides is an immutable snapshot of active flag overrides, swapped
// atomically into the provider on reload.
type Overrides struct {
	byKey map[string]Override
}

// emptyOverrides is the safe fallback: no overlays, so resolution falls
// through to the env base.
func emptyOverrides() *Overrides { return &Overrides{byKey: map[string]Override{}} }

// get returns the active override for key at instant now, if any.
func (o *Overrides) get(key string, now time.Time) (Override, bool) {
	if o == nil {
		return Override{}, false
	}
	ov, ok := o.byKey[key]
	if !ok || !ov.activeAt(now) {
		return Override{}, false
	}
	return ov, true
}

// Len reports how many overrides the snapshot carries (for the viewer/logs).
func (o *Overrides) Len() int {
	if o == nil {
		return 0
	}
	return len(o.byKey)
}

// ParseOverrides loads only registered dynamic flags and enforces DID-only
// restrictions and entry/allowlist bounds. Unknown object fields are errors;
// percentages clamp to 0..100. Unknown or non-dynamic keys are dropped.
// Callers retain the last successful snapshot when parsing fails.
func ParseOverrides(data []byte) (*Overrides, error) {
	raw := map[string]Override{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	// Bound file loading as well as writing to limit per-request scans.
	// Reject rather than truncate so a partial set cannot activate unpredictably.
	if len(raw) > MaxOverrides {
		return nil, fmt.Errorf("overrides file has %d entries, max %d", len(raw), MaxOverrides)
	}
	out := emptyOverrides()
	for k, ov := range raw {
		if !IsDynamic(k) {
			continue // drop non-dynamic / unknown flags (incl. any retired flags)
		}
		if err := validateDIDOnlyOverride(k, ov); err != nil {
			return nil, fmt.Errorf("flag %q: %w", k, err)
		}
		if len(ov.DIDs) > MaxAllowlistPerFlag {
			return nil, fmt.Errorf("flag %q allowlist has %d entries, max %d", k, len(ov.DIDs), MaxAllowlistPerFlag)
		}
		if ov.Rollout != nil {
			p := *ov.Rollout
			if p < 0 {
				p = 0
			}
			if p > 100 {
				p = 100
			}
			ov.Rollout = &p
		}
		out.byKey[k] = ov
	}
	return out, nil
}

// LoadOverridesFile returns an empty snapshot for a missing file. Other
// read or parse errors let callers retain the last successful snapshot.
func LoadOverridesFile(path string) (*Overrides, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyOverrides(), nil
	}
	if err != nil {
		return nil, err
	}
	return ParseOverrides(data)
}
