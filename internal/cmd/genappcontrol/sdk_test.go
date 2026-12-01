// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSDKTypesFollowOnlyDeclaredWireModels(t *testing.T) {
	root := t.TempDir()
	write := func(name, source string) {
		t.Helper()
		target := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("pkg/relaystore/types.go", `package relaystore
 import "time"
 type Member struct { DID string; CreatedAt time.Time; Nested *Nested }
 type Nested struct { Values []string }
 type Store struct { Database string }
 func (*Store) DeleteEverything() {}
 `)
	generated, err := sdkTypes(root, map[string][]string{"relaystore": {"Member"}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(generated)
	for _, want := range []string{"type Member struct", "type Nested struct", `"time"`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %s", want, text)
		}
	}
	for _, forbidden := range []string{"Store", "DeleteEverything", "comail-relay/pkg"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("implementation leaked: %q", forbidden)
		}
	}
}

func TestSDKTypesRejectImplementationDependencies(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pkg", "relaystore")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	source := `package relaystore
 import "github.com/driver/database"
 type Member struct { Backend database.Connection }
 `
	if err := os.WriteFile(filepath.Join(dir, "types.go"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := sdkTypes(root, map[string][]string{"relaystore": {"Member"}}); err == nil {
		t.Fatal("implementation dependency accepted as a wire type")
	}
}

func TestSDKTypesRejectCustomJSONImplementations(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pkg", "relaystore")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	source := `package relaystore
 type Member struct { DID string }
 func (Member) MarshalJSON() ([]byte, error) { return []byte("different wire shape"), nil }
 `
	if err := os.WriteFile(filepath.Join(dir, "types.go"), []byte(source), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := sdkTypes(root, map[string][]string{"relaystore": {"Member"}}); err == nil {
		t.Fatal("custom JSON behavior silently omitted from the wire type")
	}
}
