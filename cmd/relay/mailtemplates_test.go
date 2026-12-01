// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Startup must resolve defaults and operator overrides before constructing mail.
// These filesystem-only fixtures exercise configuration; no SMTP is used.
func TestLoadRelayMailTemplates(t *testing.T) {
	state := t.TempDir()
	cfg := &RelayConfig{StateDir: state}
	set, err := loadRelayMailTemplates(cfg)
	if err != nil || set != nil {
		t.Fatalf("defaults: %v %v", set, err)
	}
	cfg.BrandName = "Example Mail"
	cfg.BrandHomeURL = "https://mail.example.test"
	set, err = loadRelayMailTemplates(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if set.Brand().Name != "Example Mail" {
		t.Fatal("brand not applied")
	}
	cfg.BrandLogoURL = "javascript:alert(1)"
	if _, err = loadRelayMailTemplates(cfg); err == nil {
		t.Fatal("unsafe brand accepted")
	}
	cfg.BrandLogoURL = ""
	dir := filepath.Join(state, "mail-templates")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "body_member_welcome.html"), []byte("{{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadRelayMailTemplates(cfg); err == nil {
		t.Fatal("invalid default-directory override accepted")
	}
	cfg.MailTemplateDir = filepath.Join(state, "missing")
	if _, err = loadRelayMailTemplates(cfg); err == nil {
		t.Fatal("missing explicit directory accepted")
	}
	cfg.MailTemplateDir = state
	cfg.BrandPalette = map[string]string{"card": "red;evil"}
	if _, err = loadRelayMailTemplates(cfg); err == nil || !strings.Contains(err.Error(), "color") {
		t.Fatalf("bad palette: %v", err)
	}
}

func TestLoadRelayMailTemplatesReachesMailer(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "text_member_welcome.txt"), []byte(`Hello {{.Brand.Name}}: {{.Data.Domain}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &RelayConfig{MailTemplateDir: dir, BrandName: "Example Cooperative"}
	set, err := loadRelayMailTemplates(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var message []byte
	m := relay.NewOpMailer(relay.OpMailContext{RelayDomain: "relay.example"}, nil, func(_ relay.OpMailContext, _ relay.OpMailEnvelope, b []byte) error {
		message = append([]byte(nil), b...)
		return nil
	})
	m.SetMailTemplates(set)
	if _, err = m.SendMemberWelcome(relay.OpMailContext{RelayDomain: "relay.example"}, "member@example.test", relay.MemberWelcomeData{Domain: "mail.example"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(message), "Hello Example Cooperative: mail.example") {
		t.Fatal("configured text template did not reach sender")
	}
}
