// SPDX-License-Identifier: AGPL-3.0-or-later

// Package enroll provides the domain-ownership-proof primitives used by the
// self-service enrollment wizard.
//
// The enrollment flow replaces the earlier signature-over-nonce flow
// (rejected as too user-hostile for the target audience of small self-
// hosters) with a two-step process:
//
//  1. User submits (DID, domain). Server creates a pending_enrollments
//     record with a random token and shows DNS instructions to publish
//     `_atmos-enroll.<domain>` TXT "atmos-verify=<token>".
//  2. User clicks "Verify DNS". Server resolves the TXT record and, on
//     match, creates the member record.
//
// This package owns the DNS-side verification and token generation; the
// store package owns persistence of pending tokens. The surrounding account
// and enrollment handlers separately complete atproto OAuth DID ownership
// before invoking the DNS proof flow.
package enroll

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Sentinel errors. Callers use errors.Is to distinguish a missing record
// (tell the user "publish the record and click verify again") from a
// token mismatch (tell the user "double-check the token") from a transient
// DNS failure (tell the user "retry in a moment"). The classification
// drives the UI error message, so keep these distinct.
var (
	// ErrNoTXTRecord is returned when the _atmos-enroll.<domain> label has
	// no TXT records at all, or no TXT records beginning with atmos-verify=.
	ErrNoTXTRecord = errors.New("enroll: no atmos-verify TXT record found")
	// ErrTokenMismatch is returned when an atmos-verify= record exists but
	// its value is not the expected token.
	ErrTokenMismatch = errors.New("enroll: atmos-verify TXT value does not match expected token")
	// ErrNoSuchDomain wraps the "name does not exist" resolver outcome so
	// fake resolvers in tests can signal NXDOMAIN without importing the
	// net package's sentinel. The verifier treats this as ErrNoTXTRecord.
	ErrNoSuchDomain = errors.New("enroll: no such DNS name")
)

// TXTLookuper is the minimal interface over net.Resolver.LookupTXT that the
// verifier needs. Kept narrow so tests can substitute without dragging
// in DNS packet mocking.
type TXTLookuper interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// DomainVerifier checks that a domain's owner has published a TXT record
// naming a specific token. This proves domain control — the same primitive
// Let's Encrypt, Google Workspace, and every other ownership-verification
// system uses.
type DomainVerifier struct {
	lookuper TXTLookuper
	timeout  time.Duration
}

// NewDomainVerifier returns a verifier backed by the given lookuper. The
// timeout is applied on top of the caller's context deadline — the shorter
// wins.
func NewDomainVerifier(l TXTLookuper, timeout time.Duration) *DomainVerifier {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DomainVerifier{lookuper: l, timeout: timeout}
}

// RecordName is the well-known label where the verification TXT record must
// be published. Exposed so handlers can render the exact DNS name the user
// needs to create in their registrar UI.
func RecordName(domain string) string {
	return "_atmos-enroll." + domain
}

// ExpectedValue returns the exact TXT value the user must publish. Exposed
// for the same reason as RecordName — the wizard renders this verbatim so
// the user can copy-paste it.
func ExpectedValue(token string) string {
	return "atmos-verify=" + token
}

// Verify resolves _atmos-enroll.<domain> TXT and returns nil iff any record
// matches atmos-verify=<token> after whitespace trimming.
//
// Error classification:
//   - ErrNoTXTRecord: no matching records at the label
//   - ErrTokenMismatch: records exist but none carry the expected token
//   - any other error: treat as transient and let the user retry
func (v *DomainVerifier) Verify(ctx context.Context, domain, token string) error {
	if domain == "" || token == "" {
		return fmt.Errorf("enroll: domain and token required")
	}

	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	name := RecordName(domain)
	records, err := v.lookuper.LookupTXT(ctx, name)
	if err != nil {
		// NXDOMAIN or "no such host" mean the label doesn't exist — that's
		// functionally the same as "no atmos-verify record". Anything else
		// (SERVFAIL, timeout, network error) is transient; return it raw
		// so the caller can render "retry in a moment".
		if errors.Is(err, ErrNoSuchDomain) || isDNSNotFound(err) {
			return ErrNoTXTRecord
		}
		return fmt.Errorf("enroll: TXT lookup %q: %w", name, err)
	}

	expected := ExpectedValue(token)
	sawAtmosVerify := false
	for _, raw := range records {
		trimmed := strings.TrimSpace(raw)
		if !strings.HasPrefix(trimmed, "atmos-verify=") {
			continue
		}
		sawAtmosVerify = true
		if trimmed == expected {
			return nil
		}
	}
	if sawAtmosVerify {
		return ErrTokenMismatch
	}
	return ErrNoTXTRecord
}

// isDNSNotFound reports whether err represents NXDOMAIN or a closely-
// related "the name doesn't exist" condition. net.Resolver surfaces these
// as *net.DNSError with IsNotFound=true on Go 1.13+.
func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}

// NewToken generates a random URL-safe token suitable for embedding in
// DNS TXT records and hidden form fields. 16 bytes → 32 hex chars = 128
// bits of entropy; collisions are statistically impossible.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("enroll: generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}
