// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// TestOpMailSentLogRedactsRecipient is the PII canary for the
// `opmail.sent` log line on BOTH delivery paths (chainlink #1170):
//   - direct-MX / warmed-relay path (SendMemberWelcome), and
//   - transport path (SendSignupVerification via a wired transport).
//
// The line used to print the raw recipient (`to=<addr>`). Since the
// slog adoption (#1457) every log line ships to the central store, so
// a raw address there leaks member PII. Both paths must emit
// loghash.Recipient instead.
//
// Not parallel: log.Default() is process-global and we swap its writer.
func TestOpMailSentLogRedactsRecipient(t *testing.T) {
	loghash.SetSalt([]byte("opmail-pii-test-salt"))
	t.Cleanup(func() { loghash.SetSalt(nil) })

	cases := []struct {
		name      string
		recipient string
		run       func(t *testing.T, recipient string)
	}{
		{
			name:      "direct_mx_member_welcome",
			recipient: "secret-member@gmail.com",
			run: func(t *testing.T, recipient string) {
				mxCap := &captureOpMail{}
				m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
				if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"},
					recipient, MemberWelcomeData{Domain: "example.test"}); err != nil {
					t.Fatalf("SendMemberWelcome: %v", err)
				}
			},
		},
		{
			name:      "transport_signup_verification",
			recipient: "secret-signup@proton.me",
			run: func(t *testing.T, recipient string) {
				mxCap := &captureOpMail{}
				m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, mxCap.send)
				m.SetTransport(&captureTransport{returnID: "r_xyz"})
				if _, err := m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"},
					recipient, SignupVerificationData{VerifyURL: "https://comail.at/verify?token=x"}); err != nil {
					t.Fatalf("SendSignupVerification: %v", err)
				}
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			redacted := loghash.Recipient(c.recipient)

			var buf bytes.Buffer
			prevW, prevF := log.Writer(), log.Flags()
			log.SetOutput(&buf)
			log.SetFlags(0)
			t.Cleanup(func() { log.SetOutput(prevW); log.SetFlags(prevF) })

			c.run(t, c.recipient)

			out := buf.String()
			if !strings.Contains(out, "opmail.sent:") {
				t.Fatalf("expected opmail.sent line in log, got:\n%s", out)
			}
			if strings.Contains(out, c.recipient) {
				t.Errorf("raw recipient PII leaked into opmail.sent log: %q\nfull log:\n%s", c.recipient, out)
			}
			if !strings.Contains(out, redacted) {
				t.Errorf("expected redacted recipient %q in opmail.sent log, got:\n%s", redacted, out)
			}
		})
	}
}
