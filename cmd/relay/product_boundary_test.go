// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayExecutableHasNoInboxPackageDependency(t *testing.T) {
	command := exec.Command("go", "list", "-mod=readonly", "-deps", "-f", "{{.ImportPath}}", ".")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("dependency inventory: %v\n%s", err, output)
	}
	for _, path := range strings.Fields(string(output)) {
		if strings.HasPrefix(path, "github.com/comail-atproto/comail-inbox/") {
			t.Fatalf("Relay executable imports Inbox package %s", path)
		}
	}
}
