// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

// Relay persists overrides to its private file; web installs fetched snapshots
// with ApplyOverrides. Write validation rejects unknown and non-dynamic flags.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/comail-atproto/comail-relay/internal/dirsync"
)

// MaxOverrides bounds how many flags may carry an override at once — a
// sanity cap on the persisted file and the per-request bucket cost.
const MaxOverrides = 64

// MaxAllowlistPerFlag bounds the pinned-DID list per flag so an override
// can't balloon the per-request allowlist scan.
const MaxAllowlistPerFlag = 256

// ValidateOverride checks one flag override for the write path. It rejects
// any non-Dynamic or unknown flag (incl. retired flags), an empty
// (no-directive) override, an out-of-range rollout, a malformed DID,
// and an over-long allowlist.
func ValidateOverride(key string, ov Override) error {
	if !IsDynamic(key) {
		return fmt.Errorf("flag %q is not overridable (unknown or non-dynamic)", key)
	}
	if !ov.effective() {
		return errors.New("override sets no value/rollout/dids")
	}
	// DID-only is a registry-level security invariant, not merely a UI hint.
	// Keeping it here covers the browser, bearer API, direct file writer, and
	// any future caller. An explicit false remains a valid live kill switch;
	// enabling requires an explicit DID allowlist.
	if err := validateDIDOnlyOverride(key, ov); err != nil {
		return err
	}
	if ov.Rollout != nil && (*ov.Rollout < 0 || *ov.Rollout > 100) {
		return fmt.Errorf("rollout %d out of range 0..100", *ov.Rollout)
	}
	if len(ov.DIDs) > MaxAllowlistPerFlag {
		return fmt.Errorf("allowlist has %d entries, max %d", len(ov.DIDs), MaxAllowlistPerFlag)
	}
	for _, d := range ov.DIDs {
		if !strings.HasPrefix(d, "did:") {
			return fmt.Errorf("allowlist entry %q is not a DID", d)
		}
	}
	return nil
}

// validateDIDOnlyOverride is shared by both write-time validation and the
// tolerant file parser. That second call site matters: a hand-edited file must
// not bypass the same audience ceiling enforced by the UI and bearer API.
func validateDIDOnlyOverride(key string, ov Override) error {
	if !IsDIDOnly(key) {
		return nil
	}
	if ov.Value != nil && *ov.Value {
		return errors.New("DID-only flag cannot be enabled globally")
	}
	if ov.Rollout != nil {
		return errors.New("DID-only flag cannot use percentage rollout")
	}
	return nil
}

// SnapshotMap returns a copy of the override map for serialization (the
// admin GET endpoint and the writer). Nil receiver yields an empty map.
func (o *Overrides) SnapshotMap() map[string]Override {
	out := make(map[string]Override)
	if o == nil {
		return out
	}
	for k, v := range o.byKey {
		out[k] = v
	}
	return out
}

// MarshalJSON serializes the active override map (so an *Overrides can be
// written to the file or returned by the admin GET endpoint).
func (o *Overrides) MarshalJSON() ([]byte, error) {
	return json.Marshal(o.SnapshotMap())
}

// WriteOverrideFile validates every entry before atomically replacing path
// with a mode-0600 file in the same directory. It syncs the temporary file
// before rename and attempts directory sync afterward. Rename replaces a
// target symlink rather than following it; readers never see a partial file.
func WriteOverrideFile(path string, m map[string]Override) (err error) {
	for k, ov := range m {
		if verr := ValidateOverride(k, ov); verr != nil {
			return fmt.Errorf("validate %q: %w", k, verr)
		}
	}
	if len(m) > MaxOverrides {
		return fmt.Errorf("%d overrides exceeds max %d", len(m), MaxOverrides)
	}

	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal overrides: %w", err)
	}

	return writeOverrideBytes(path, data)
}

// WriteSingleOverride changes one control while retaining other owners' stored
// fields, including controls this binary does not recognize. Readers still
// apply only validated registered flags. The caller serializes runtime writers.
func WriteSingleOverride(path, key string, override Override) error {
	if err := ValidateOverride(key, override); err != nil {
		return err
	}
	entries := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(data, &entries); err != nil {
			return err
		}
	}
	if entries == nil {
		entries = map[string]json.RawMessage{}
	}
	encoded, err := json.Marshal(override)
	if err != nil {
		return err
	}
	entries[key] = encoded
	if len(entries) > MaxOverrides {
		return fmt.Errorf("too many overrides")
	}
	data, err = json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return writeOverrideBytes(path, data)
}

func writeOverrideBytes(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".flag-overrides-*.tmp") // 0600, random name
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	// Best-effort cleanup if we bail before the rename.
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("fsync temp: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	// Attempt directory sync so the rename survives a crash.
	if d, derr := os.Open(dir); derr == nil {
		_ = dirsync.Sync(d)
		_ = d.Close()
	}
	return nil
}

// ApplyOverrides installs o as the process provider's live snapshot. Used
// by the web binary after it pulls a snapshot from the relay (it has no
// local overrides file). A nil provider (Init not run) is a no-op.
func ApplyOverrides(o *Overrides) {
	pkgProvider.SetOverrides(o)
}
