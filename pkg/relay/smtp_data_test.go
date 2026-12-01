// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/emersion/go-smtp"
)

func TestSMTPDataReadErrors(t *testing.T) {
	inbound := NewInboundServer(InboundConfig{Domain: "relay.test"}, nil, nil)
	submission := &smtpSession{member: &AuthMember{DID: "did:plc:synthetic"}}
	for name, data := range map[string]func(io.Reader) error{
		"inbound":    (&inboundSession{server: inbound}).Data,
		"submission": submission.Data,
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				err  error
				code int
				enh  smtp.EnhancedCode
			}{
				{"oversized", smtp.ErrDataTooLarge, 552, smtp.EnhancedCode{5, 3, 4}},
				{"wrapped oversized", fmt.Errorf("read: %w", smtp.ErrDataTooLarge), 552, smtp.EnhancedCode{5, 3, 4}},
				{"other read failure", io.ErrUnexpectedEOF, 451, smtp.EnhancedCode{4, 3, 0}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					err := data(iotest.ErrReader(tc.err))
					var smtpErr *smtp.SMTPError
					if !errors.As(err, &smtpErr) {
						t.Fatalf("DATA error = %v, want SMTP error", err)
					}
					if smtpErr.Code != tc.code || smtpErr.EnhancedCode != tc.enh {
						t.Fatalf("DATA response = %v, want %d %v", smtpErr, tc.code, tc.enh)
					}
				})
			}
		})
	}
}

func TestSMTPOversizedDataResponse(t *testing.T) {
	const apiKey = "atmos_synthetic_oversize"
	hash, err := HashAPIKey(apiKey)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(context.Context, string) (*MemberWithDomains, error) {
		return &MemberWithDomains{
			DID: "did:plc:synthetic", Status: relaystore.StatusActive,
			Domains: []DomainInfo{{Domain: "sender.test", APIKeyHash: hash}},
		}, nil
	}
	for _, name := range []string{"inbound", "submission"} {
		t.Run(name, func(t *testing.T) {
			ln := bindTestListener(t)
			addr := ln.Addr().String()
			if name == "inbound" {
				srv := NewInboundServer(InboundConfig{Domain: "relay.test", MaxMsgSize: 1024}, nil, nil)
				startInboundTestServer(t, srv, ln)
			} else {
				srv := NewSMTPServer(SMTPConfig{Domain: "relay.test", MaxMsgSize: 1024}, lookup, nil, nil)
				srv.server.AllowInsecureAuth = true
				startTestSMTP(t, ln, srv.ServeListener, srv.Close)
			}
			client := newRawSMTP(t, addr)
			defer client.close()
			expect := func(command, want string) {
				t.Helper()
				if got := client.send(t, command); !strings.HasPrefix(got, want) {
					t.Fatalf("SMTP response = %q, want prefix %q", got, want)
				}
			}
			expect("EHLO client.test\r\n", "250")
			if name == "submission" {
				plain := base64.StdEncoding.EncodeToString([]byte("\x00did:plc:synthetic\x00" + apiKey))
				expect("AUTH PLAIN "+plain+"\r\n", "235")
			}
			for _, tc := range []struct{ body, want string }{
				{strings.Repeat(strings.Repeat("x", 76)+"\r\n", 15), "552 5.3.4"},
				{"small message\r\n", "250"},
			} {
				expect("MAIL FROM:<sender@sender.test>\r\n", "250")
				expect("RCPT TO:<postmaster@relay.test>\r\n", "250")
				expect("DATA\r\n", "354")
				expect("From: sender@sender.test\r\nSubject: synthetic\r\n\r\n"+tc.body+".\r\n", tc.want)
			}
		})
	}
}
