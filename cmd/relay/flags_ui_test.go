// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func testFlipHandler(t *testing.T) (http.Handler, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, flagOverridesFilename)
	audit := filepath.Join(dir, flagOverridesAuditFilename)
	snap := func() []featureflags.Resolution {
		return featureflags.Snapshot(featureflags.BinaryRelay, featureflags.Features{})
	}
	return testFlagAuthorityHandler(path, audit, snap), path, audit
}

// flipReq builds a browser-style form POST (query carries key+action, body
// carries reason/rollout — r.ParseForm merges both).
func flipReq(query, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/admin/flags/ui/override?"+query, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestFlagAuthority_OnWritesFileAndAudit(t *testing.T) {
	h, path, audit := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=launch+test"))
	if rec.Code != http.StatusOK {
		t.Fatalf("on flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := ov.SnapshotMap()["test_dynamic"]; got.Value == nil || !*got.Value {
		t.Errorf("test_dynamic not flipped on: %+v", ov.SnapshotMap())
	}
	data, _ := os.ReadFile(audit)
	if !strings.Contains(string(data), "launch test") {
		t.Errorf("audit missing UI reason: %s", data)
	}
	// The authority returns a mutation result independently of rendering.
	if rec.Body.String() != "Saved" {
		t.Error("authority result missing")
	}
}

// TestFlagAuthority_DIDs pins the per-DID live flip (chainlink #1024): a valid DID
// allowlist writes a DIDs override (flag resolves ON only for those DIDs);
// empty or malformed DIDs are 400 and never write a partial override.
func TestFlagAuthority_DIDs(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaokii5cqx"

	// Valid allowlist -> 200, override carries exactly the DIDs.
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=dids", "reason=enable+for+me&dids="+did))
	if rec.Code != http.StatusOK {
		t.Fatalf("dids flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := ov.SnapshotMap()["test_dynamic"]
	if len(got.DIDs) != 1 || got.DIDs[0] != did {
		t.Errorf("override DIDs = %v, want [%s]", got.DIDs, did)
	}
	if got.Value != nil {
		t.Errorf("a DIDs override must not also force a global value: %+v", got)
	}

	// Empty DIDs -> 400, nothing written.
	h2, path2, _ := testFlipHandler(t)
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, flipReq("key=test_dynamic&action=dids", "reason=x&dids=+"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("empty dids: code = %d, want 400", rec.Code)
	}
	if ov2, _ := featureflags.LoadOverridesFile(path2); ov2 != nil && ov2.Len() != 0 {
		t.Errorf("empty dids should not write an override, got %d", ov2.Len())
	}

	// Malformed DID -> 400.
	h3, _, _ := testFlipHandler(t)
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, flipReq("key=test_dynamic&action=dids", "reason=x&dids=not-a-did"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed did: code = %d, want 400", rec.Code)
	}
}

func TestFlagAuthority_DIDMutationsPreserveOtherMembers(t *testing.T) {
	const (
		didA = "did:plc:aaaaaaaaaaaaaaaaokii5cqx"
		didB = "did:plc:aaaaaaaaaaaaaaaanjrd6gbi"
		didC = "did:plc:aaaaaaaaaaaaaaaahderr72s"
		didD = "did:plc:aaaaaaaaaaaaaaaashyn7k4f"
	)

	h, path, _ := testFlipHandler(t)
	if err := featureflags.WriteOverrideFile(path, map[string]featureflags.Override{
		testDynamicFlag: {DIDs: []string{didA, didB, didC}},
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=add-dids", "reason=add+one&dids="+didD))
	if rec.Code != http.StatusOK {
		t.Fatalf("add member: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	assertOverrideDIDs(t, path, []string{didA, didB, didC, didD})

	time.Sleep(minOverrideWriteInterval)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=remove-did", "reason=remove+one&dids="+didB))
	if rec.Code != http.StatusOK {
		t.Fatalf("remove member: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	assertOverrideDIDs(t, path, []string{didA, didC, didD})
}

func TestPersistMutateOverrideDIDsPreservesBootstrapAndFinalRemovalStaysOff(t *testing.T) {
	const (
		didA = "did:plc:aaaaaaaaaaaaaaaaokii5cqx"
		didB = "did:plc:aaaaaaaaaaaaaaaanjrd6gbi"
		didC = "did:plc:aaaaaaaaaaaaaaaahderr72s"
	)

	t.Run("add merges with bootstrap cohort", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, flagOverridesFilename)
		changed, err := persistMutateOverrideDIDs(
			path, filepath.Join(dir, flagOverridesAuditFilename), "test", "expand pilot",
			testDynamicFlag, "until-cleared", overrideDIDAdd,
			[]string{didC}, []string{didA, didB}, nil, time.Time{},
		)
		if err != nil || !changed {
			t.Fatalf("mutation = (%v, %v), want changed without error", changed, err)
		}
		assertOverrideDIDs(t, path, []string{didA, didB, didC})
	})

	t.Run("remove keeps other bootstrap members", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, flagOverridesFilename)
		changed, err := persistMutateOverrideDIDs(
			path, filepath.Join(dir, flagOverridesAuditFilename), "test", "shrink pilot",
			testDynamicFlag, "until-cleared", overrideDIDRemove,
			[]string{didA}, []string{didA, didB}, nil, time.Time{},
		)
		if err != nil || !changed {
			t.Fatalf("mutation = (%v, %v), want changed without error", changed, err)
		}
		assertOverrideDIDs(t, path, []string{didB})
	})

	t.Run("removing final member cannot fall back to bootstrap", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, flagOverridesFilename)
		changed, err := persistMutateOverrideDIDs(
			path, filepath.Join(dir, flagOverridesAuditFilename), "test", "end pilot",
			testDynamicFlag, "until-cleared", overrideDIDRemove,
			[]string{didA}, []string{didA}, nil, time.Time{},
		)
		if err != nil || !changed {
			t.Fatalf("mutation = (%v, %v), want changed without error", changed, err)
		}
		ov, err := featureflags.LoadOverridesFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got := ov.SnapshotMap()[testDynamicFlag]
		if got.Value == nil || *got.Value || len(got.DIDs) != 0 {
			t.Fatalf("final removal override = %+v, want explicit false", got)
		}
	})
}

func assertOverrideDIDs(t *testing.T, path string, want []string) {
	t.Helper()
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := ov.SnapshotMap()[testDynamicFlag].DIDs
	if len(got) != len(want) {
		t.Fatalf("override DIDs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("override DIDs = %v, want %v", got, want)
		}
	}
}

func TestFlagAuthority_RequiresReason(t *testing.T) {
	h, _, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason="))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("blank reason: code = %d, want 400", rec.Code)
	}
}

func TestFlagAuthority_RejectsNonDynamic(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	// oauth_encryption is retired; it's unknown → non-dynamic → rejected.
	h.ServeHTTP(rec, flipReq("key=oauth_encryption&action=on", "reason=nope"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("SECURITY: unknown/retired oauth_encryption flip code = %d, want 400", rec.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("SECURITY: no file should be written for a non-dynamic flag")
	}
}

func TestFlagAuthority_RolloutValidation(t *testing.T) {
	h, _, _ := testFlipHandler(t)
	// Non-numeric rollout -> 400.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=rollout", "reason=x&rollout=abc"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("non-numeric rollout: code = %d, want 400", rec.Code)
	}
	// Valid rollout -> 200.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=rollout", "reason=ramp&rollout=25"))
	if rec.Code != http.StatusOK {
		t.Errorf("valid rollout: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
}

func TestFlagAuthority_Clear(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	// Set then clear (two real writes — space them past the rate limiter).
	h.ServeHTTP(httptest.NewRecorder(), flipReq("key=test_dynamic&action=on", "reason=set"))
	time.Sleep(minOverrideWriteInterval)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=clear", "reason=revert"))
	if rec.Code != http.StatusOK {
		t.Fatalf("clear: code = %d, want 200", rec.Code)
	}
	ov, _ := featureflags.LoadOverridesFile(path)
	if _, ok := ov.SnapshotMap()["test_dynamic"]; ok {
		t.Error("override should be gone after clear")
	}
}

func TestFlagAuthority_UnknownAction(t *testing.T) {
	h, _, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=bogus", "reason=x"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown action: code = %d, want 400", rec.Code)
	}
}

// TestFlagAuthority_EnvPinnedRejectedServerSide: a set on an env-pinned flag is
// rejected by the server (409), not just disabled in the UI — so a crafted
// POST can't store a no-op override that silently activates later.
func TestFlagAuthority_EnvPinnedRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, flagOverridesFilename)
	audit := filepath.Join(dir, flagOverridesAuditFilename)
	// Relay snapshot where test_dynamic is env-pinned (Present=true).
	snap := func() []featureflags.Resolution {
		return featureflags.SnapshotResolved(featureflags.BinaryRelay, featureflags.Features{testDynamicFlag: true}, nil, nil)
	}
	h := testFlagAuthorityHandler(path, audit, snap)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=x"))
	if rec.Code != http.StatusConflict {
		t.Errorf("env-pinned set: code = %d, want 409", rec.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("env-pinned set should not write a file")
	}
	// Clear is still allowed (cleanup) even when env-pinned.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=clear", "reason=cleanup"))
	if rec.Code != http.StatusOK {
		t.Errorf("env-pinned clear: code = %d, want 200", rec.Code)
	}
}

// TestFlagAuthority_InvalidDoesNotBurnWindow: an invalid request (blank reason)
// must NOT consume the rate-limit window, so a valid write immediately after
// still succeeds. The 429 boundary itself is covered deterministically in
// TestOverrideWriteLimiter_Allow — asserting it here would depend on two
// calls landing <250ms apart, which flaked under CI load.
func TestFlagAuthority_InvalidDoesNotBurnWindow(t *testing.T) {
	h, _, _ := testFlipHandler(t)
	// Invalid (blank reason) -> 400, must not consume the limiter.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason="))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid request code = %d, want 400", rec.Code)
	}
	// Valid write immediately after still succeeds (window not burned).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=a"))
	if rec.Code != http.StatusOK {
		t.Errorf("valid write after invalid: code = %d, want 200 (window must not be burned)", rec.Code)
	}
}

// Exercise the serving authority with typed inputs; browser parsing/CSRF and
// rendering are tested by the Operator owner.
func testFlagAuthorityHandler(path, audit string, snap func() []featureflags.Resolution) http.Handler {
	control := &flagsControl{overridesPath: path, auditPath: audit, snapshot: snap}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", 400)
			return
		}
		result, err := control.ApplyFlagOverride(r.Context(), appcontrol.FlagOverrideRequest{Key: r.FormValue("key"), Action: r.FormValue("action"), Reason: r.FormValue("reason"), TTL: r.FormValue("ttl"), Rollout: r.FormValue("rollout"), DIDs: r.FormValue("dids")}, r.RemoteAddr)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if result.Status != 200 {
			http.Error(w, result.Message, result.Status)
			return
		}
		w.Write([]byte("Saved"))
	})
}
