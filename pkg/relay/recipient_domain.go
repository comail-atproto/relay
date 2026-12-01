// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"

	"github.com/emersion/go-smtp"
)

// reservedExampleDomains are the DNS names reserved by RFC 2606 for
// documentation. IANA publishes null MX records for these domains, so an
// address beneath any of them can never receive mail.
var reservedExampleDomains = [...]string{
	"example.com",
	"example.net",
	"example.org",
}

// ValidateRecipientDomain rejects envelope recipients beneath IANA's example
// domains. Keeping this check in the shared relay package lets SMTP reject at
// RCPT time while non-SMTP submission paths enforce the same policy before
// queue capacity or sender rate budget is consumed.
func ValidateRecipientDomain(recipient string) error {
	at := strings.LastIndexByte(recipient, '@')
	if at < 0 || at == len(recipient)-1 {
		return nil // Address syntax is validated by the calling submission path.
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(recipient[at+1:])), ".")
	for _, reserved := range reservedExampleDomains {
		if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return &smtp.SMTPError{
				Code:         556,
				EnhancedCode: smtp.EnhancedCode{5, 1, 10},
				Message:      "Recipient domain does not accept mail",
			}
		}
	}
	return nil
}
