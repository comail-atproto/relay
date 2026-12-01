// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Keep the compiled commands and their tests independent of other applications.
func TestRelayExecutableExcludesApplicationDependencies(t *testing.T) {
	command := exec.Command("go", "list", "-mod=readonly", "-deps", "-test", "-f", "{{.ImportPath}}", ".")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("dependency inventory: %v\n%s", err, output)
	}
	for _, path := range strings.Fields(string(output)) {
		if isApplicationDependency(path) {
			t.Fatalf("Relay executable imports application package %s", path)
		}
	}
}

// Removing imports alone must not leave an application module requirement.
func TestApplicationModuleManifestExcludesApplicationDependencies(t *testing.T) {
	command := exec.Command("go", "mod", "edit", "-json")
	command.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	output, err := command.Output()
	if err != nil {
		t.Fatalf("read module manifest: %v", err)
	}
	var manifest struct {
		Require []struct{ Path, Version string }
		Replace []struct {
			Old struct{ Path, Version string }
			New struct{ Path, Version string }
		}
	}
	if err := json.Unmarshal(output, &manifest); err != nil {
		t.Fatalf("decode module manifest: %v", err)
	}
	for _, req := range manifest.Require {
		if isApplicationDependency(req.Path) {
			t.Fatalf("module manifest requires another application: %s %s", req.Path, req.Version)
		}
	}
	for _, rep := range manifest.Replace {
		for _, path := range []string{rep.Old.Path, rep.New.Path} {
			if isApplicationDependency(path) {
				t.Fatalf("module manifest replaces another application: %s", path)
			}
		}
	}
}

// Check dependency module identities, including replacement modules.
func TestApplicationModuleGraphExcludesApplicationDependencies(t *testing.T) {
	command := exec.Command("go", "list", "-mod=readonly", "-deps", "-test", "-f", "{{with .Module}}{{.Path}}{{with .Replace}} {{.Path}}{{end}}{{end}}", ".")
	command.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	index, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("module inventory: %v\n%s", err, index)
	}
	for _, path := range strings.Fields(string(index)) {
		if isApplicationDependency(path) {
			t.Fatalf("module graph contains application module: %s", path)
		}
	}
}

func isApplicationDependency(path string) bool {
	return strings.HasPrefix(path, "github.com/comail-atproto/comail-accounts") ||
		strings.HasPrefix(path, "github.com/comail-atproto/comail-relay/pkg/admin/ui") ||
		strings.HasPrefix(path, "github.com/comail-atproto/comail-relay/pkg/adminclient") ||
		strings.HasPrefix(path, "github.com/comail-atproto/comail-relay/web/templates") ||
		strings.HasPrefix(path, "github.com/comail-atproto/comail-admin-ops") ||
		strings.HasPrefix(path, "github.com/comail-atproto/comail-inbox")
}
