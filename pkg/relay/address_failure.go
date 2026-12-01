// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"regexp"
	"strconv"
)

// RecipientAddressFailure reports whether a permanent delivery failure is
// attributable to the recipient address itself — the mailbox or its domain
// does not exist, or the mailbox has been disabled — as opposed to a
// permanent failure caused by something else: the sending IP's reputation,
// message content, a full mailbox, or a receiver policy rule.
//
// A hard bounce contributes to a member's bounce rate, but only explicit
// recipient-failure evidence may create a lasting suppression for that
// member and recipient. A shared-IP policy block says nothing about the
// recipient's ability to receive mail.
//
// So a suppression row is written only when the failure says the address
// is gone. Both inputs are optional: status is the RFC 3464 Status field
// from a DSN ("5.1.1"), diag is the Diagnostic-Code or the raw SMTP
// response text, which usually embeds the same enhanced code. The
// inputs must contain an allowlisted enhanced code. A generic code does
// not hide a specific code in the other input. Conflicting non-address or
// non-permanent codes prevent suppression. Bare SMTP codes and diagnostic
// prose are insufficient: "does not exist" may describe the sender, and
// "user unknown" may describe a policy lookup. These remain bounce events
// without creating suppression rows.
func RecipientAddressFailure(status, diag string) bool {
	addressFailure := false
	for _, input := range []string{status, diag} {
		code, ok := parseEnhancedCode(input)
		if !ok || !code.decisive() {
			continue
		}
		if !code.addressFailure() {
			return false
		}
		addressFailure = true
	}
	return addressFailure
}

// enhancedCode is an RFC 3463 X.Y.Z enhanced status code.
type enhancedCode struct{ class, subject, detail int }

// enhancedCodeRE matches an enhanced status code that is not part of a
// larger dotted token (an IP address, a version string).
var enhancedCodeRE = regexp.MustCompile(`(?:^|[^0-9.])([245])\.(\d{1,3})\.(\d{1,3})(?:[^0-9.]|$)`)

func parseEnhancedCode(s string) (enhancedCode, bool) {
	m := enhancedCodeRE.FindStringSubmatch(s)
	if m == nil {
		return enhancedCode{}, false
	}
	class, _ := strconv.Atoi(m[1])
	subject, _ := strconv.Atoi(m[2])
	detail, _ := strconv.Atoi(m[3])
	return enhancedCode{class: class, subject: subject, detail: detail}, true
}

// decisive reports whether the code carries enough information to settle
// the question on its own. Success and transient codes rule out permanent
// suppression even when generic. 5.0.0, 5.1.0 and 5.2.0 require a specific
// code in the other input.
func (c enhancedCode) decisive() bool {
	if c.class != 5 {
		return true
	}
	if c.subject == 0 {
		return false
	}
	if c.detail == 0 && (c.subject == 1 || c.subject == 2) {
		return false
	}
	return true
}

// addressFailure is the allowlist of permanent address-status codes:
//
//	5.1.1  bad destination mailbox address (user unknown)
//	5.1.2  bad destination system address (domain does not exist)
//	5.1.3  bad destination mailbox address syntax
//	5.1.6  destination mailbox has moved, no forwarding address
//	5.1.10 recipient address has null MX (RFC 7505)
//	5.2.1  mailbox disabled, not accepting messages
//
// Everything else — 5.1.7/5.1.8 (sender address, not recipient), 5.2.2
// (mailbox full), 5.3.x (mail system), 5.4.x (network), 5.5.x (protocol),
// 5.6.x (content), 5.7.x (security/policy) — is a real permanent failure
// that says nothing about whether the address exists.
func (c enhancedCode) addressFailure() bool {
	if c.class != 5 {
		return false
	}
	switch c.subject {
	case 1:
		switch c.detail {
		case 1, 2, 3, 6, 10:
			return true
		}
	case 2:
		return c.detail == 1
	}
	return false
}
