// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func TestOperatorFlagDefinitionsComeFromOwnedRegistry(t *testing.T) {
	definitions, err := NewRuntime(RuntimeOptions{}).GetFlagDefinitions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expected := 0
	for _, flag := range featureflags.Registry {
		if !flag.ConsumedBy(featureflags.BinaryRelay) && !flag.ConsumedBy(featureflags.BinaryWeb) {
			continue
		}
		expected++
		found := false
		for _, definition := range definitions {
			if definition.Key == flag.Key {
				found = true
				if definition.EnvVar != flag.EnvVar || definition.Description != flag.Description || definition.Dynamic != flag.Dynamic || definition.DIDOnly != flag.DIDOnly {
					t.Fatalf("metadata drift for %s", flag.Key)
				}
			}
		}
		if !found {
			t.Fatalf("missing definition %s", flag.Key)
		}
	}
	if len(definitions) != expected {
		t.Fatalf("definitions=%d, want %d", len(definitions), expected)
	}
	if len(definitions) > 0 {
		definitions[0].Binaries[0] = "tampered"
		fresh, err := NewRuntime(RuntimeOptions{}).GetFlagDefinitions(t.Context())
		if err != nil || fresh[0].Binaries[0] == "tampered" {
			t.Fatal("caller mutated owner registry")
		}
	}
}
