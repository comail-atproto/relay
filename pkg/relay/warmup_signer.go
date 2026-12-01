// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"

	"github.com/emersion/go-msgauth/dkim"
)

// WarmupSigner produces a SINGLE RSA DKIM signature using a verbatim selector,
// for IP-warming mail sent from an unaffiliated domain (chainlink #1231/#1273).
//
// It deliberately does NOT reuse DKIMSigner / DualDomainSigner: those sign the
// dual RSA+Ed25519 pair the production relay needs for DMARC alignment + FBL
// routing, AND they append "r"/"e" to the base selector (so a base of "warm1"
// would publish as "warm1r._domainkey" / "warm1e._domainkey"). The EU-warmer's
// DNS is intentionally minimal — a single RSA record published at the EXACT
// configured selector, so the warmer signs with that selector verbatim and RSA only.
//
// This is NOT new DKIM crypto: it reuses the same vendored
// github.com/emersion/go-msgauth/dkim signer the relay uses, the same SHA-256
// hash, and the same relaxed canonicalization the library defaults to. It only
// differs in selector naming (verbatim, not suffixed) and algorithm count
// (RSA-only, not dual). Keeping it as a separate, tiny signer means the warming
// path can never accidentally drag in the operator/member dual-domain stacking
// that would couple it to the atmos.email reputation we are isolating from.
type WarmupSigner struct {
	rsaPriv  *rsa.PrivateKey
	domain   string
	selector string
}

// warmupSignedHeaderKeys is the header set the warmup signature covers. It is a
// strict subset of the relay's set: only the headers a plain personal email
// actually carries. No list-unsubscribe / feedback-id / member-DID headers —
// the warmer sends nothing list-like and has no member identity. "from" must be
// covered so d= matches the From domain for DMARC alignment.
//
// "reply-to" is covered because the warming From domain is deliberately
// send-only (SPF -all, no MX), so a bare reply to it bounces; the builder
// stamps a Reply-To pointing at a monitored, receivable operator mailbox so the
// operator's replies land instead of bouncing. Signing it keeps the invariant
// that every header the message carries is under the signature. The DKIM signer
// simply omits any listed key that a given message does not actually carry, so
// warming mail built without a Reply-To (the header is optional) still signs
// cleanly.
var warmupSignedHeaderKeys = []string{
	"from", "to", "subject", "date", "message-id",
	"content-type", "mime-version", "reply-to",
}

// NewWarmupSigner builds a single-RSA warmup signer. selector is used VERBATIM
// (no "r"/"e" suffix), so it must equal the published DNS selector exactly.
// Returns an error rather than signing if any required field is missing — the
// caller (cmd/eu-warmer) treats that as "key absent, send nothing".
func NewWarmupSigner(rsaPriv *rsa.PrivateKey, domain, selector string) (*WarmupSigner, error) {
	if rsaPriv == nil {
		return nil, fmt.Errorf("warmup signer: nil RSA private key")
	}
	if domain == "" {
		return nil, fmt.Errorf("warmup signer: empty domain")
	}
	if selector == "" {
		return nil, fmt.Errorf("warmup signer: empty selector")
	}
	return &WarmupSigner{rsaPriv: rsaPriv, domain: domain, selector: selector}, nil
}

// WarmupSignerFromPKCS8 parses a PKCS#8-encoded RSA private key (the same
// encoding the relay's operator/member keys use) and returns a WarmupSigner.
// Centralizing the parse here keeps cmd/eu-warmer free of any crypto/x509
// handling — it just reads bytes from disk and hands them over.
func WarmupSignerFromPKCS8(rsaPKCS8 []byte, domain, selector string) (*WarmupSigner, error) {
	if len(rsaPKCS8) == 0 {
		return nil, fmt.Errorf("warmup signer: empty RSA key bytes")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(rsaPKCS8)
	if err != nil {
		return nil, fmt.Errorf("warmup signer: parse PKCS#8 RSA key: %w", err)
	}
	rsaKey, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("warmup signer: expected RSA key, got %T", keyAny)
	}
	return NewWarmupSigner(rsaKey, domain, selector)
}

// Sign reads a message from r and returns it with one RSA DKIM-Signature header
// prepended.
func (s *WarmupSigner) Sign(r io.Reader) ([]byte, error) {
	msgBytes, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("warmup signer: read message: %w", err)
	}
	opts := &dkim.SignOptions{
		Domain:     s.domain,
		Selector:   s.selector,
		Signer:     s.rsaPriv,
		Hash:       crypto.SHA256,
		HeaderKeys: warmupSignedHeaderKeys,
	}
	var buf bytes.Buffer
	if err := dkim.Sign(&buf, bytes.NewReader(msgBytes), opts); err != nil {
		return nil, fmt.Errorf("warmup signer: RSA DKIM sign: %w", err)
	}
	return buf.Bytes(), nil
}
