// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWriteSingleOverride_PreservesOtherStoredFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flags.json")
	original := []byte(`{"inbound_apps":{"value":true,"dids":[],"expires_at":null},"another_owner":{"value":false,"rollout":null}}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	zero := 0
	if err := WriteSingleOverride(path, ApplicationBounces, Override{Rollout: &zero, DIDs: []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if err := json.Unmarshal(original, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	delete(after, ApplicationBounces)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("other stored fields changed: before=%s after=%s", original, data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("override file permissions changed")
	}
	if err := WriteSingleOverride(path, ApplicationBounces, Override{DIDs: []string{"not-a-did"}}); err == nil {
		t.Fatal("invalid target accepted")
	}
	rejected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(rejected) != string(data) {
		t.Fatal("invalid update modified the file")
	}
}
