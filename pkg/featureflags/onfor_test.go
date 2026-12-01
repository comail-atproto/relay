// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"context"
	"testing"
)

func TestOnFor_PerDIDOverrideTargets(t *testing.T) {
	withDynamicTestFlag(t, "test_dyn")
	Init(nil) // sets pkgProvider/pkgClient; env unset
	t.Cleanup(func() { pkgProvider.SetOverrides(nil) })

	const pin = "did:plc:pin"
	const other = "did:plc:other"
	pkgProvider.SetOverrides(&Overrides{byKey: map[string]Override{
		"test_dyn": {DIDs: []string{pin}},
	}})

	ctx := context.Background()
	if !OnFor(ctx, "test_dyn", pin) {
		t.Error("OnFor(allowlisted DID) = false, want true — per-DID flip did not reach the call site")
	}
	if OnFor(ctx, "test_dyn", other) {
		t.Error("OnFor(non-allowlisted DID) = true, want false — DID allowlist leaked to everyone")
	}
	if OnFor(ctx, "test_dyn", "") {
		t.Error("OnFor(empty DID) = true, want false — degraded to targetless but matched anyway")
	}
	if On(ctx, "test_dyn") {
		t.Error("On (targetless) = true, want false — a DID-only override must not flip the binary-wide gate")
	}
}

func TestOnFor_EmptyDIDMatchesOn(t *testing.T) {
	Init(Features{"test_global": true})
	ctx := context.Background()
	if OnFor(ctx, "test_global", "") != On(ctx, "test_global") {
		t.Error("OnFor(empty) != On for a global flag; degrade contract broken")
	}
	if !OnFor(ctx, "test_global", "did:plc:anyone") {
		t.Error("env-true flag must stay on for a targeted DID too")
	}
}
