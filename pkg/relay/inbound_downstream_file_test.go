// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/emersion/go-smtp"
)

func TestRuntimeRoutingOutageCannotFallThroughOrBreakStaticInbox(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, fmt.Sprintf("%x.json", sha256.Sum256([]byte("shared.example.test"))))
	server := NewInboundServer(InboundConfig{Domain: "relay.example.test"}, nil, nil)
	if err := server.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{{Domain: "inbox.example.test", Address: "127.0.0.1:2525", TLSServerName: "inbox.example.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := server.SetDownstreamSMTPRoutesDirectory(directory); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	server.SetReplyForwarding(func(context.Context, string) (string, bool) { lookups++; return "other@example.test", true }, &stubForwarder{}, nil)
	session := &inboundSession{server: server, from: "sender@example.test"}
	if err := os.WriteFile(path, []byte(`{"domain":"shared.example.test","address":"127.0.0.1:8098","tlsServerName":"app.example.test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := session.classifyRcpt("team@shared.example.test"); err != nil || result.class != rcptDownstreamSMTP {
		t.Fatalf("runtime routing failed: %+v %v", result, err)
	}
	if err := os.WriteFile(path, []byte(`invalid`), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := session.classifyRcpt("team@inbox.example.test"); err != nil || result.class != rcptDownstreamSMTP {
		t.Fatalf("static owner changed: %+v %v", result, err)
	}
	_, err := session.classifyRcpt("team@shared.example.test")
	var smtpError *smtp.SMTPError
	if !errors.As(err, &smtpError) || smtpError.Code != 451 || lookups != 0 {
		t.Fatalf("routing failed open: %v, member lookups %d", err, lookups)
	}
	if _, err := session.classifyRcpt("team@other.example.test"); err != nil || lookups != 1 {
		t.Fatalf("unrelated member domain stopped: %v, lookups %d", err, lookups)
	}
}

func TestRuntimeDownstreamRoutesPreserveStaticOwnersAndReload(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, fmt.Sprintf("%x.json", sha256.Sum256([]byte("shared.example.test"))))
	table := downstreamRouteDirectory{path: directory, relayDomain: "relay.example.test", static: []DownstreamSMTPRoute{
		{Domain: "inbox.example.test", Address: "127.0.0.1:2525", TLSServerName: "inbox.example.test"},
	}}
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"domain":"shared.example.test","address":"127.0.0.1:8098","tlsServerName":"app.example.test"}`)
	route, ok, err := table.lookup("shared.example.test")
	if err != nil || !ok || route.Address != "127.0.0.1:8098" {
		t.Fatalf("lookup: %+v %v %v", route, ok, err)
	}
	write(`{"domain":"inbox.example.test","address":"127.0.0.1:8098","tlsServerName":"app.example.test"}`)
	if _, _, err := table.lookup("shared.example.test"); err == nil {
		t.Fatal("runtime route replaced a static owner")
	}
	write(`{"domain":"shared.example.test","address":"127.0.0.1:8099","tlsServerName":"app.example.test"}`)
	if route, ok, err := table.lookup("shared.example.test"); err != nil || !ok || route.Address != "127.0.0.1:8099" {
		t.Fatalf("updated route not loaded: %+v %v %v", route, ok, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := table.lookup("unknown.example.test"); err != nil || ok {
		t.Fatalf("unassigned domain failed: %v %v", ok, err)
	}
	if err := os.Remove(directory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := table.lookup("shared.example.test"); err == nil {
		t.Fatal("missing routing directory silently fell through")
	}
}

func TestRuntimeDownstreamRoutesRejectUnsafeSnapshots(t *testing.T) {
	for _, input := range []string{
		`{"domain":"relay.example.test","address":"127.0.0.1:8098","tlsServerName":"app.example.test"}`,
		`{"domain":"shared.example.test","address":"127.0.0.1:8098","tlsServerName":"app.example.test","disableTLS":true}`,
		`[] []`, `null`, `{"routes":[]}`,
	} {
		t.Run(input, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, fmt.Sprintf("%x.json", sha256.Sum256([]byte("shared.example.test"))))
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			table := downstreamRouteDirectory{path: directory, relayDomain: "relay.example.test"}
			if _, _, err := table.lookup("shared.example.test"); err == nil {
				t.Fatal("unsafe routing snapshot accepted")
			}
		})
	}
}
