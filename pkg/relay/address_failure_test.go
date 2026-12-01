// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

// TestRecipientAddressFailure pins the boundary that decides whether a hard
// bounce may write a suppression row (#542). The negative cases matter more
// than the positive ones: each is a permanent 5xx that today counts as a
// hard bounce and must NOT suppress the recipient, because the address is
// fine and the failure is about the pool, the content, or the mailbox state.
func TestRecipientAddressFailure(t *testing.T) {
	cases := []struct {
		name   string
		status string
		diag   string
		want   bool
	}{
		// Enhanced code in the DSN Status field.
		{"5.1.1 user unknown", "5.1.1", "smtp; 550 5.1.1 User unknown", true},
		{"5.1.2 bad domain", "5.1.2", "smtp; 550 5.1.2 Domain not found", true},
		{"5.1.3 bad syntax", "5.1.3", "", true},
		{"5.1.6 mailbox moved", "5.1.6", "", true},
		{"5.1.10 null MX", "5.1.10", "smtp; 556 5.1.10 Recipient address has null MX", true},
		{"5.2.1 mailbox disabled", "5.2.1", "smtp; 550 5.2.1 The email account that you tried to reach is disabled", true},

		// Permanent, but not about the address.
		{"5.7.1 policy block", "5.7.1", "smtp; 550 5.7.1 Our system has detected that this message is likely unsolicited", false},
		{"5.7.26 auth policy", "5.7.26", "smtp; 550 5.7.26 Unauthenticated email is not accepted", false},
		{"5.2.2 mailbox full", "5.2.2", "smtp; 552 5.2.2 The email account is over quota", false},
		{"5.3.4 message too large", "5.3.4", "smtp; 552 5.3.4 Message size exceeds fixed limit", false},
		{"5.4.1 no answer from host", "5.4.1", "", false},
		{"5.6.0 content rejected", "5.6.0", "smtp; 554 5.6.0 Message contains invalid header", false},
		{"5.1.7 bad sender address", "5.1.7", "smtp; 550 5.1.7 Sender address rejected", false},
		{"5.1.8 bad sender system", "5.1.8", "", false},

		// Transient never suppresses, whatever the text says.
		{"4.2.2 mailbox full transient", "4.2.2", "smtp; 452 4.2.2 Mailbox full", false},
		{"4.1.1 transient user unknown text", "4.1.1", "smtp; 450 4.1.1 User unknown (greylisted)", false},

		// A specific code overrides suggestive text in either direction.
		{"policy code with user-unknown text", "5.7.1", "smtp; 550 5.7.1 user unknown to policy engine", false},
		{"address code with bland text", "5.1.1", "smtp; 550 Requested action not taken", true},

		// Undefined codes cannot turn unstructured text into a lasting block.
		{"5.0.0 with user unknown", "5.0.0", "smtp; 550 5.0.0 <x@example.test>: User unknown", false},
		{"5.0.0 with policy text", "5.0.0", "smtp; 550 5.0.0 Blocked by spam policy", false},
		{"5.1.0 with no such user", "5.1.0", "smtp; 550 No such user here", false},
		{"5.1.0 bland", "5.1.0", "smtp; 550 Address rejected", false},
		{"generic status preserves diagnostic policy", "5.0.0", "smtp; 550 5.7.1 sender domain does not exist", false},
		{"generic address status preserves diagnostic policy", "5.1.0", "smtp; 550 5.7.1 user unknown to policy directory", false},
		{"generic status uses specific diagnostic", "5.0.0", "smtp; 550 5.1.1 Requested action not taken", true},
		{"generic mailbox status uses specific diagnostic", "5.2.0", "smtp; 550 5.1.1 Requested action not taken", true},
		{"transient generic status", "4.0.0", "smtp; 450 user unknown", false},
		{"transient generic diagnostic", "", "450 4.0.0 user unknown", false},
		{"success generic status", "2.0.0", "user unknown", false},
		{"conflicting address and policy codes", "5.1.1", "smtp; 550 5.7.1 User unknown to policy engine", false},
		{"conflicting address and transient codes", "5.1.1", "smtp; 450 4.0.0 User unknown", false},
		{"conflicting policy and address codes", "5.7.1", "smtp; 550 5.1.1 User unknown", false},

		// No DSN status: code embedded in the diagnostic / SMTP response.
		{"code only in diag", "", "550 5.1.1 The email account that you tried to reach does not exist", true},
		{"policy code only in diag", "", "550 5.7.1 [203.0.113.7] IP blocked", false},
		{"code after ip address", "", "550-5.7.1 [203.0.113.7 12] Our system has detected", false},

		// Bare SMTP responses lack the evidence needed for suppression.
		{"bare 550 user unknown", "", "550 user unknown", false},
		{"exim unrouteable", "", "550 Unrouteable address", false},
		{"gmail does not exist", "", "550 The email account that you tried to reach does not exist", false},
		{"invalid recipient", "", "550 Invalid recipient <x@example.test>", false},
		{"sender domain does not exist", "", "550 sender domain does not exist", false},
		{"sender mailbox does not exist", "", "550 sender mailbox doesn't exist", false},
		{"sender user unknown", "", "MAIL FROM: 550 user unknown", false},
		{"bare 550 mailbox unavailable", "", "550 Requested action not taken: mailbox unavailable", false},
		{"bare 550 address rejected", "", "550 Recipient address rejected: Access denied", false},
		{"bare 554 relay denied", "", "554 Relay access denied", false},
		{"bare 550 blocked", "", "550 Message rejected due to sender reputation", false},

		// Nothing at all: never suppress.
		{"empty", "", "", false},
		{"non-DSN fallback text", "", "non-DSN bounce message from mailer-daemon@mx.example.test", false},

		// Version-like and IP-like dotted tokens are not enhanced codes.
		{"ip address is not a code", "", "550 blocked from 5.1.1.9", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RecipientAddressFailure(tc.status, tc.diag); got != tc.want {
				t.Errorf("RecipientAddressFailure(%q, %q) = %v, want %v", tc.status, tc.diag, got, tc.want)
			}
		})
	}
}
