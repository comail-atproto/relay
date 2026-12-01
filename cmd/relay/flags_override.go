// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Live flag-override admin endpoints (chainlink #877, P3b).
//
//	POST   /admin/flags/override   set/replace one flag's override
//	DELETE /admin/flags/override   remove one flag's override (?key=) or all (?all=true)
//	GET    /admin/flags/overrides  current override snapshot
//
// All three live on the relay's private-only admin mux and are bearer-authed
// against the admin token(s). These writes change behavior, so they add: a required
// X-Comail-Reason header (recorded in an append-only audit log written BEFORE
// the file swap), a min-interval rate limit (bound a runaway caller), strict
// validation (Dynamic flags only — oauth_encryption is unreachable), a TTL
// policy (a flip is DURABLE BY DEFAULT — persistent, never expires; a finite
// TTL is opt-in and capped — chainlink #1395), and an atomic 0600 file write.
//
// The relay owns the overrides file. Writes apply to the relay's provider
// immediately; its file watcher (StartOverridesWatcher) also reconciles within
// its poll interval.

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

const (
	// flagOverridesFilename is the relay-private overrides file under StateDir.
	flagOverridesFilename = "flag-overrides.json"
	// flagOverridesAuditFilename is the append-only audit log of every flip.
	flagOverridesAuditFilename = "flag-overrides-audit.log"

	// maxOverrideBytes caps the request body for a single override write.
	maxOverrideBytes = 16 << 10

	// A runtime override is DURABLE BY DEFAULT (chainlink #1395): omitting
	// ttl_seconds creates a persistent override with NO expiry that lives
	// until an operator clears it — an operator flip should persist with no
	// surprise expiry. A finite ttl_seconds is OPT-IN for a temporary
	// experiment and is still capped so a stale finite override can't outrank
	// the env var forever.
	//
	// maxOverrideTTL caps an operator-supplied FINITE TTL (bearer API + UI).
	// Persistent (until-cleared) overrides are unbounded by design.
	maxOverrideTTL = 7 * 24 * time.Hour
	// minOverrideWriteInterval rate-limits writes process-wide.
	minOverrideWriteInterval = 250 * time.Millisecond
)

// overrideRequest is the POST body: a flag key plus any subset of override
// directives and an optional TTL (seconds). Omitting ttl_seconds (or 0) makes
// the override PERSISTENT (never expires); a positive value is a finite
// lifetime, capped at maxOverrideTTL; negative is rejected.
type overrideRequest struct {
	Key        string   `json:"key"`
	Value      *bool    `json:"value,omitempty"`
	Rollout    *int     `json:"rollout,omitempty"`
	DIDs       []string `json:"dids,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

// overrideWriteLimiter is a trivial process-wide min-interval gate so a
// misbehaving automation can't thrash the file + both pollers.
type overrideWriteLimiter struct {
	mu   sync.Mutex
	last time.Time
	// clock is the time source; nil means time.Now. Injectable so the
	// rate-limit boundary can be tested deterministically without wall-clock
	// sleeps (which flaked under CI load).
	clock func() time.Time
}

func (l *overrideWriteLimiter) now() time.Time {
	if l.clock != nil {
		return l.clock()
	}
	return time.Now()
}

func (l *overrideWriteLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.last.IsZero() && now.Sub(l.last) < minOverrideWriteInterval {
		return false
	}
	l.last = now
	return true
}

// auditEntry is one append-only audit-log line.
type auditEntry = appcontrol.FlagAuditEntry

// bearerAuthorized reports whether the request carries an
// "Authorization: Bearer <tok>" header matching a configured admin token.
func bearerAuthorized(r *http.Request, tokens []string) bool {
	const prefix = "Bearer "
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), prefix)
	if !ok {
		return false
	}
	for _, token := range tokens {
		if token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1 {
			return true
		}
	}
	return false
}

type overrideDIDMutation string

const (
	overrideDIDAdd    overrideDIDMutation = "member_add"
	overrideDIDRemove overrideDIDMutation = "member_remove"
)

// appendAudit writes one JSON line to the audit log (append-only, 0600).
// Called BEFORE the file swap so a crash mid-operation still records intent
// (the log over-records rather than under-records — the safe direction for
// an audit trail). The file grows unbounded but slowly (writes are
// rate-limited to >=250ms apart and are rare manual ops); rotation is left
// to an external logrotate on the host rather than reimplemented here.
func appendAudit(path string, e auditEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// flagOverrideHandler backs POST + DELETE /admin/flags/override. overridesPath
// and auditPath live under the relay StateDir; tokens are the admin token(s).
func flagOverrideHandler(overridesPath, auditPath string, tokens []string) http.Handler {
	limiter := &overrideWriteLimiter{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Bearer only — never cookie auth (no ambient-credential CSRF path).
		if !bearerAuthorized(r, tokens) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reason := r.Header.Get("X-Comail-Reason")
		if reason == "" {
			http.Error(w, "X-Comail-Reason header required", http.StatusBadRequest)
			return
		}
		if !limiter.allow() {
			// Tell a scripted operator to back off; POST and DELETE hold
			// independent limiters, so a revert is never throttled by a set.
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many writes, slow down", http.StatusTooManyRequests)
			return
		}

		switch r.Method {
		case http.MethodDelete:
			handleOverrideDelete(w, r, overridesPath, auditPath, reason)
		case http.MethodPost:
			handleOverrideSet(w, r, overridesPath, auditPath, reason)
		}
	})
}

// overrideWriteMu serializes the read-modify-write of the overrides file
// across ALL writers (the bearer API and the browser UI hold separate rate
// limiters, so without this an interleaved load→write could lose an update).
// The file write itself is atomic; this guards the load+merge+write cycle.
var overrideWriteMu sync.Mutex

// persistSetOverride audits then atomically writes a set of `key`'s override
// and applies it to the live provider. The caller MUST have already run
// featureflags.ValidateOverride(key, ov). ttlLabel is the human-readable TTL
// choice recorded in the audit log (e.g. "24h", "7d", "30d", "until-cleared").
// Shared by the bearer API and the browser UI so the two write paths cannot
// drift.
func persistSetOverride(overridesPath, auditPath, remoteAddr, reason, key, ttlLabel string, ov featureflags.Override) error {
	overrideWriteMu.Lock()
	defer overrideWriteMu.Unlock()
	cur, err := featureflags.LoadOverridesFile(overridesPath)
	if err != nil {
		return fmt.Errorf("read current overrides: %w", err)
	}
	m := cur.SnapshotMap()
	before := lookupOverride(m, key)
	// Audit BEFORE the swap so intent survives a crash mid-write.
	if err := appendAudit(auditPath, auditEntry{
		Timestamp: time.Now().UTC(), RemoteAddr: remoteAddr, Action: "set",
		Key: key, Reason: reason, TTL: ttlLabel, Before: before, After: &ov,
	}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	m[key] = ov
	if err := featureflags.WriteOverrideFile(overridesPath, m); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	applyOverridesNow(overridesPath)
	return nil
}

// persistMutateOverrideDIDs adds or removes individual members without replacing
// the rest of a flag's effective audience. baselineDIDs/baselineRollout are the
// currently resolved targeting values (including deploy-time bootstrap pins).
// If another writer changed the live override after that snapshot was taken, the
// latest file value wins because the load and mutation happen under the shared
// write lock.
//
// Removing the final member writes an explicit false override. An empty
// Override is invalid and, more importantly, would fall through to bootstrap
// targeting and silently re-enable the member we just removed.
func persistMutateOverrideDIDs(
	overridesPath, auditPath, remoteAddr, reason, key, ttlLabel string,
	mutation overrideDIDMutation,
	requested, baselineDIDs []string,
	baselineRollout *int,
	expiresAt time.Time,
) (bool, error) {
	overrideWriteMu.Lock()
	defer overrideWriteMu.Unlock()

	cur, err := featureflags.LoadOverridesFile(overridesPath)
	if err != nil {
		return false, fmt.Errorf("read current overrides: %w", err)
	}
	m := cur.SnapshotMap()
	before := lookupOverride(m, key)

	dids := append([]string(nil), baselineDIDs...)
	rollout := cloneIntPtr(baselineRollout)
	now := time.Now().UTC()
	if before != nil && before.Value == nil &&
		(before.ExpiresAt.IsZero() || now.Before(before.ExpiresAt)) {
		// The file is authoritative if it carries a live targeting override.
		dids = append([]string(nil), before.DIDs...)
		rollout = cloneIntPtr(before.Rollout)
	}

	wanted := make(map[string]struct{}, len(requested))
	for _, did := range requested {
		wanted[did] = struct{}{}
	}

	changed := false
	switch mutation {
	case overrideDIDAdd:
		seen := make(map[string]struct{}, len(dids)+len(requested))
		out := make([]string, 0, len(dids)+len(requested))
		for _, did := range append(dids, requested...) {
			if _, ok := seen[did]; ok {
				continue
			}
			seen[did] = struct{}{}
			out = append(out, did)
		}
		changed = len(out) != len(dids)
		dids = out
	case overrideDIDRemove:
		out := make([]string, 0, len(dids))
		for _, did := range dids {
			if _, remove := wanted[did]; remove {
				changed = true
				continue
			}
			out = append(out, did)
		}
		dids = out
	default:
		return false, fmt.Errorf("unknown DID mutation %q", mutation)
	}
	if !changed {
		return false, nil
	}

	after := featureflags.Override{DIDs: dids, Rollout: rollout, ExpiresAt: expiresAt}
	if len(dids) == 0 && rollout == nil {
		off := false
		after = featureflags.Override{Value: &off, ExpiresAt: expiresAt}
	}
	if !relayFlagKey(key) {
		return false, fmt.Errorf("flag is not owned by Relay")
	}
	if err := featureflags.ValidateOverride(key, after); err != nil {
		return false, fmt.Errorf("validate mutated override: %w", err)
	}
	if err := appendAudit(auditPath, auditEntry{
		Timestamp: now, RemoteAddr: remoteAddr, Action: string(mutation),
		Key: key, Reason: reason, TTL: ttlLabel, Subjects: requested, Before: before, After: &after,
	}); err != nil {
		return false, fmt.Errorf("audit: %w", err)
	}
	m[key] = after
	if err := featureflags.WriteOverrideFile(overridesPath, m); err != nil {
		return false, fmt.Errorf("write: %w", err)
	}
	applyOverridesNow(overridesPath)
	return true, nil
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// persistDeleteOverride removes `key`'s override (audit + atomic write +
// apply). Returns (false, nil) when there was no override for key.
func persistDeleteOverride(overridesPath, auditPath, remoteAddr, reason, key string) (bool, error) {
	overrideWriteMu.Lock()
	defer overrideWriteMu.Unlock()
	cur, err := featureflags.LoadOverridesFile(overridesPath)
	if err != nil {
		return false, fmt.Errorf("read current overrides: %w", err)
	}
	m := cur.SnapshotMap()
	before := lookupOverride(m, key)
	if before == nil {
		return false, nil
	}
	if err := appendAudit(auditPath, auditEntry{
		Timestamp: time.Now().UTC(), RemoteAddr: remoteAddr, Action: "delete",
		Key: key, Reason: reason, Before: before,
	}); err != nil {
		return false, fmt.Errorf("audit: %w", err)
	}
	delete(m, key)
	if err := featureflags.WriteOverrideFile(overridesPath, m); err != nil {
		return false, fmt.Errorf("write: %w", err)
	}
	applyOverridesNow(overridesPath)
	return true, nil
}

// persistClearAll removes owned Relay/Web overrides and preserves other owners.
func persistClearAll(overridesPath, auditPath, remoteAddr, reason string) error {
	overrideWriteMu.Lock()
	defer overrideWriteMu.Unlock()
	if err := appendAudit(auditPath, auditEntry{
		Timestamp: time.Now().UTC(), RemoteAddr: remoteAddr, Action: "clear", Reason: reason,
	}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	current, err := featureflags.LoadOverridesFile(overridesPath)
	if err != nil {
		return fmt.Errorf("read current overrides: %w", err)
	}
	remaining := current.SnapshotMap()
	for key := range remaining {
		if relayFlagKey(key) {
			delete(remaining, key)
		}
	}
	if err := featureflags.WriteOverrideFile(overridesPath, remaining); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	applyOverridesNow(overridesPath)
	return nil
}

func handleOverrideSet(w http.ResponseWriter, r *http.Request, overridesPath, auditPath, reason string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOverrideBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req overrideRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	// ttl_seconds policy (chainlink #1395): durable by default.
	//   - omitted / 0  -> PERSISTENT override (zero ExpiresAt, never expires).
	//   - positive     -> finite override, capped at maxOverrideTTL (a stale
	//                     finite override must not outrank the env var forever).
	//   - negative     -> rejected.
	// A persistent override carries the "until-cleared" audit label; a finite
	// one records its duration (e.g. "24h", "168h" / "7d"). The eval logic
	// itself is unchanged: a zero ExpiresAt already means never-expire.
	if req.TTLSeconds < 0 {
		http.Error(w, "ttl_seconds must be zero (persistent) or a positive number of seconds", http.StatusBadRequest)
		return
	}
	var (
		expiresAt time.Time
		ttlLabel  string
	)
	if req.TTLSeconds == 0 {
		// Persistent: zero ExpiresAt => never expires until manually cleared.
		expiresAt = time.Time{}
		ttlLabel = "until-cleared"
	} else {
		ttl := time.Duration(req.TTLSeconds) * time.Second
		if ttl > maxOverrideTTL {
			ttl = maxOverrideTTL
		}
		expiresAt = time.Now().UTC().Add(ttl)
		ttlLabel = ttl.String()
	}
	ov := featureflags.Override{
		Value:     req.Value,
		Rollout:   req.Rollout,
		DIDs:      req.DIDs,
		ExpiresAt: expiresAt,
	}
	if !relayFlagKey(req.Key) {
		http.Error(w, "flag is not owned by Relay", http.StatusBadRequest)
		return
	}
	if err := featureflags.ValidateOverride(req.Key, ov); err != nil {
		http.Error(w, "invalid override: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := persistSetOverride(overridesPath, auditPath, r.RemoteAddr, reason, req.Key, ttlLabel, ov); err != nil {
		http.Error(w, "write failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func handleOverrideDelete(w http.ResponseWriter, r *http.Request, overridesPath, auditPath, reason string) {
	if r.URL.Query().Get("all") == "true" {
		if err := persistClearAll(overridesPath, auditPath, r.RemoteAddr, reason); err != nil {
			http.Error(w, "write failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		http.Error(w, "key query param required (or all=true)", http.StatusBadRequest)
		return
	}
	if !relayFlagKey(key) {
		http.Error(w, "flag is not owned by this service", http.StatusBadRequest)
		return
	}
	found, err := persistDeleteOverride(overridesPath, auditPath, r.RemoteAddr, reason, key)
	if err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no override for that flag", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// applyOverridesNow reloads the file and applies it to the relay's provider
// immediately, so a flip takes effect without waiting for the poll tick.
// Best-effort: the watcher reconciles on its next tick regardless.
func applyOverridesNow(overridesPath string) {
	if ov, err := featureflags.LoadOverridesFile(overridesPath); err == nil {
		featureflags.ApplyOverrides(ov)
	}
}

func lookupOverride(m map[string]featureflags.Override, key string) *featureflags.Override {
	if ov, ok := m[key]; ok {
		return &ov
	}
	return nil
}

// flagOverridesGetHandler backs the bearer-authenticated override snapshot.
func flagOverridesGetHandler(overridesPath string, tokens []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !bearerAuthorized(r, tokens) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		cur, err := featureflags.LoadOverridesFile(overridesPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "cannot read overrides", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		owned := cur.SnapshotMap()
		for key := range owned {
			if !relayFlagKey(key) {
				delete(owned, key)
			}
		}
		_ = json.NewEncoder(w).Encode(owned)
	})
}
