// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestLabelerDoesNotImportRelayOrApplications(t *testing.T) {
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
			for _, prefix := range []string{"github.com/comail-atproto/comail-relay/pkg/relay", "github.com/comail-atproto/comail-relay/pkg/relaystore", "github.com/comail-atproto/comail-inbox/internal/inbox", "github.com/comail-atproto/comail-inbox/pkg/mailstore", "github.com/comail-atproto/comail-inbox/pkg/webmaild", "github.com/comail-atproto/comail-relay/pkg/marque", "github.com/comail-atproto/comail-inbox/pkg/stalwartmgmt"} {
				if path == prefix || strings.HasPrefix(path, prefix+"/") {
					t.Errorf("%s imports %s; labeler must build without relay and applications", name, path)
				}
			}
		}
	}
}
