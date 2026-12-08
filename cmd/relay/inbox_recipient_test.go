// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestInboxRecipientClientUsesScopedSocket(t *testing.T) {
	const token = "synthetic-inbox-classifier-token-00000000"
	server, err := appcontrol.NewServer("inbox-recipient", token, nil)
	if err != nil {
		t.Fatal(err)
	}
	appcontrol.Register(server, "ClassifyRecipient", func(_ context.Context, in inboxRecipientRequest) (inboxRecipientResponse, error) {
		return inboxRecipientResponse{State: string(relay.InboxRecipientEligible)}, nil
	})
	dir, err := os.MkdirTemp("/tmp", "irc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "authority.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, server)
	wire, err := appcontrol.NewClient(path, "inbox-recipient", token, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	state, err := lookupInboxRecipient(context.Background(), wire, "user@example.test")
	if err != nil || state != relay.InboxRecipientEligible {
		t.Fatalf("state %q err %v", state, err)
	}
}

func TestInboxRecipientConfigurationIsOptIn(t *testing.T) {
	server := relay.NewInboundServer(relay.InboundConfig{Domain: "atmos.email"}, nil, nil)
	if err := configureInboxRecipient(server, &RelayConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := configureInboxRecipient(server, &RelayConfig{InboxRecipientSocket: "/tmp/missing.sock"}); err == nil {
		t.Fatal("partial classifier configuration accepted")
	}
}

func TestInboxRecipientConfigurationDomains(t *testing.T) {
	const token = "synthetic-inbox-classifier-token-00000000"
	directory := t.TempDir()
	tokenFile := filepath.Join(directory, "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &RelayConfig{
		InboxRecipientSocket:      filepath.Join(directory, "classifier.sock"),
		InboxRecipientTokenFile:   tokenFile,
		InboxRecipientRouteDomain: "comail.at",
		DownstreamSMTPRoutes: []relay.DownstreamSMTPRoute{
			{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"},
		},
	}
	for _, tc := range []struct {
		name    string
		domains []string
		valid   bool
	}{
		{"missing", nil, false},
		{"exact", []string{"example.test"}, true},
		{"dynamic", []string{"*"}, true},
		{"mixed", []string{"*", "example.test"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.InboxRecipientDomains = tc.domains
			server := relay.NewInboundServer(relay.InboundConfig{Domain: "atmos.email"}, nil, nil)
			if err := configureInboxRecipient(server, cfg); (err == nil) != tc.valid {
				t.Fatalf("configure classifier: %v, valid=%v", err, tc.valid)
			}
		})
	}
}
