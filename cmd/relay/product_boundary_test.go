// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

func TestRelayExecutablesCompileNoInboxProductSource(t *testing.T) {
	type listedPackage struct {
		Dir        string
		ImportPath string
		GoFiles    []string
		CgoFiles   []string
	}

	command := exec.Command("go", "list", "-mod=readonly", "-deps", "-json", ".")
	output, err := command.Output()
	if err != nil {
		t.Fatalf("dependency inventory: %v", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(output)))
	for {
		var pkg listedPackage
		if err := decoder.Decode(&pkg); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode dependency inventory: %v", err)
		}
		if !strings.HasPrefix(pkg.ImportPath, "github.com/comail-atproto/comail-relay") {
			continue
		}
		for _, name := range append(pkg.GoFiles, pkg.CgoFiles...) {
			path := filepath.Join(pkg.Dir, name)
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read compiled source %s: %v", path, err)
			}
			for _, forbidden := range []string{
				"AccessApproval", "access_requests", "accessApproval",
				"InboxBridge", "InboxPDShadow", "InboxPDAuthority", "InboxPDOnboarding",
				"InboxSignupPublic", "InboxMarketingLaunch", "BinaryInbox",
				"inbox_mailboxes", "inbox_pds_bindings", "inbox_waitlist",
				"domain_offerings", "DomainOffering", "InboxEnabled", "ByomcEnabled",
				"AppPasswordStore", "VacationStore", "GroupwareService", "RulesStore",
				"DeviceEnrollmentHandoff", "device_enrollment_bindings", "WebmailIssuer",
				"/api/v1/account/groupware", "/api/v1/account/app-passwords",
				"/api/v1/account/vacation", "/api/v1/account/rules",
			} {
				if strings.Contains(string(contents), forbidden) {
					t.Errorf("compiled Relay source %s contains Inbox-owned term %q", pkg.ImportPath+"/"+name, forbidden)
				}
			}
		}
	}
}
