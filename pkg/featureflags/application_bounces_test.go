// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"context"
	"testing"
)

func TestApplicationBouncesDefaultOffDynamicDIDTargets(t *testing.T) {
	const key = "application_bounces"
	if !IsDynamic(key) {
		t.Fatal("application_bounces must be registered as dynamic")
	}
	Init(nil)
	t.Cleanup(func() { Init(nil) })
	ctx := context.Background()
	if OnFor(ctx, key, "did:plc:forum") {
		t.Fatal("application feedback defaults on")
	}
	pkgProvider.SetOverrides(&Overrides{byKey: map[string]Override{key: {DIDs: []string{"did:plc:forum"}}}})
	if !OnFor(ctx, key, "did:plc:forum") || OnFor(ctx, key, "did:plc:other") || On(ctx, key) {
		t.Fatal("DID targeting leaked or failed")
	}
	off := false
	pkgProvider.SetOverrides(&Overrides{byKey: map[string]Override{key: {Value: &off}}})
	if OnFor(ctx, key, "did:plc:forum") {
		t.Fatal("live off did not stop application feedback")
	}
}
