// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Keep direct mailbox dependencies out of the relay and its test fixtures.
// Shared-store dependencies are handled at the persistence boundary.
func TestRelayDoesNotDirectlyImportMailboxApplications(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, app := range []string{"github.com/comail-atproto/comail-inbox/internal/inbox", "github.com/comail-atproto/comail-inbox/pkg/mailstore"} {
				if path == app || strings.HasPrefix(path, app+"/") {
					t.Errorf("%s imports application package %s", name, path)
				}
			}
		}
	}
}
