// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func TestFlagsControlPreservesValidatedWritesAndAudit(t *testing.T) {
	dir := t.TempDir()
	control := &flagsControl{
		overridesPath: filepath.Join(dir, flagOverridesFilename),
		auditPath:     filepath.Join(dir, flagOverridesAuditFilename),
		snapshot: func() []featureflags.Resolution {
			return featureflags.Snapshot(featureflags.BinaryRelay, featureflags.Features{})
		},
	}
	in := appcontrol.FlagOverrideRequest{Key: "test_dynamic", Action: "on", Reason: "separate operator"}
	result, err := control.ApplyFlagOverride(context.Background(), in, "did:plc:operator")
	if err != nil || result.Status != http.StatusOK {
		t.Fatalf("apply=%+v %v", result, err)
	}
	state, err := control.GetFlagsState(context.Background())
	if err != nil || len(state.Audit) != 1 || state.Audit[0].RemoteAddr != "did:plc:operator" || state.Audit[0].Reason != in.Reason {
		t.Fatalf("state=%+v %v", state, err)
	}
	in.Key = "oauth_encryption"
	result, err = control.ApplyFlagOverride(context.Background(), in, "did:plc:operator")
	if err != nil || result.Status != http.StatusBadRequest {
		t.Fatalf("non-dynamic flag accepted: %+v %v", result, err)
	}
}

func TestFlagsStateHidesRetiredWebPolicyWithoutRewritingHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	for _, key := range []string{"pricing_preview", "retired_policy", "other_retired_policy"} {
		if err := appendAudit(path, auditEntry{Key: key, Action: "set", Reason: "historical"}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	featureflags.Init(nil)
	enabled := true
	featureflags.ApplyOverrides(featureflags.OverridesFromMap(map[string]featureflags.Override{"pricing_preview": {Value: &enabled}, "retired_policy": {Value: &enabled}}))
	t.Cleanup(func() { featureflags.ApplyOverrides(nil) })
	c := &flagsControl{auditPath: path, snapshot: func() []featureflags.Resolution { return nil }}
	state, err := c.GetFlagsState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Overrides) != 0 {
		t.Fatalf("retired overrides exposed: %+v", state.Overrides)
	}
	if len(state.Audit) != 0 {
		t.Fatalf("retired audit exposed: %+v", state.Audit)
	}
	if len(state.Reports) != 0 {
		t.Fatalf("reports=%+v, want empty compatibility field", state.Reports)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("historical persisted audit changed")
	}
}

func TestRelayFlagClearDropsUnsupportedHistoricalState(t *testing.T) {
	featureflags.Init(nil)
	t.Cleanup(func() { featureflags.ApplyOverrides(nil) })
	dir := t.TempDir()
	path, audit := filepath.Join(dir, "overrides.json"), filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"test_dynamic":{"value":true},"retired_policy":{"value":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := persistClearAll(path, audit, "actor", "clear owned policy"); err != nil {
		t.Fatal(err)
	}
	saved, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := saved.SnapshotMap()
	if _, exists := rows["retired_policy"]; exists {
		t.Fatal("unsupported policy retained by Relay clear")
	}
	if _, exists := rows["test_dynamic"]; exists {
		t.Fatal("Relay policy not cleared")
	}
	state, err := (&flagsControl{auditPath: audit, snapshot: func() []featureflags.Resolution { return nil }}).GetFlagsState(t.Context())
	if err != nil || len(state.Audit) != 1 || state.Audit[0].Action != "clear" {
		t.Fatalf("owned clear audit=%+v %v", state.Audit, err)
	}
	get := httptest.NewRequest(http.MethodGet, "/admin/flags/overrides", nil)
	get.Header.Set("Authorization", "Bearer synthetic-token")
	response := httptest.NewRecorder()
	flagOverridesGetHandler(path, []string{"synthetic-token"}).ServeHTTP(response, get)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "retired_policy") {
		t.Fatalf("other-owner policy GET=%d %s", response.Code, response.Body.String())
	}
	r := httptest.NewRequest(http.MethodDelete, "/admin/flags/overrides?key=retired_policy", nil)
	w := httptest.NewRecorder()
	handleOverrideDelete(w, r, path, audit, "wrong owner")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("other-owner delete=%d", w.Code)
	}
}
