// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// DMARCReportVerifier authenticates the report transport, not the observations
// it claims. Only operator-trusted signing domains can contribute to health.
// A valid signature from an arbitrary sender is not sufficient (RFC 9990 8.2).
type DMARCReportVerifier struct {
	TrustedDomains []string
	LookupTXT      func(context.Context, string) ([]string, error)
}

// Verify requires a full-body DKIM signature from an explicitly trusted domain
// aligned with the single From address. Untrusted signatures never cause DNS
// lookups. The caller supplies a deadline; signature verification is capped.
func (v *DMARCReportVerifier) Verify(ctx context.Context, data []byte) (string, error) {
	trusted := make(map[string]bool, len(v.TrustedDomains))
	for _, domain := range v.TrustedDomains {
		if d := strings.ToLower(strings.TrimSpace(domain)); d != "" {
			trusted[d] = true
		}
	}
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil || len(message.Header["From"]) != 1 {
		return "", errors.New("report requires one From header")
	}
	addresses, err := message.Header.AddressList("From")
	if err != nil || len(addresses) != 1 {
		return "", errors.New("report requires one From address")
	}
	_, fromDomain, ok := strings.Cut(addresses[0].Address, "@")
	if !ok {
		return "", errors.New("report From address has no domain")
	}
	fromDomain = strings.ToLower(fromDomain)
	lookup := v.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(data), &dkim.VerifyOptions{
		MaxVerifications: 4,
		LookupTXT: func(name string) ([]string, error) {
			_, domain, ok := strings.Cut(strings.ToLower(name), "._domainkey.")
			if !ok || !trusted[domain] {
				return nil, errors.New("untrusted report signing domain")
			}
			return lookup(ctx, name)
		},
	})
	if err != nil {
		return "", errors.New("report signature verification failed")
	}
	for _, verification := range verifications {
		domain := strings.ToLower(verification.Domain)
		if verification.Err != nil || !trusted[domain] || (fromDomain != domain && !strings.HasSuffix(fromDomain, "."+domain)) {
			continue
		}
		// MIME interpretation must be protected along with the report body.
		protected := true
		for _, header := range []string{"Content-Type", "Content-Transfer-Encoding", "Mime-Version"} {
			values := message.Header[header]
			if len(values) > 1 {
				protected = false
				break
			}
			if len(values) == 0 {
				continue
			}
			signed := false
			for _, name := range verification.HeaderKeys {
				if strings.EqualFold(name, header) {
					signed = true
					break
				}
			}
			if !signed {
				protected = false
				break
			}
		}
		if protected {
			return domain, nil
		}
	}
	return "", errors.New("no trusted, aligned report signature")
}

// DefaultDMARCReporterDomains is the conservative initial reporter trust set.
// Operators can replace it with the signing domains of their report sources.
func DefaultDMARCReporterDomains() []string {
	return []string{"google.com", "microsoft.com"}
}
