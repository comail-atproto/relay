// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// DKIMKeys holds a dual keypair (RSA-2048 + Ed25519) for DKIM signing.
type DKIMKeys struct {
	Selector string
	RSAPriv  *rsa.PrivateKey
	EdPriv   ed25519.PrivateKey
	stored   [2][sha256.Size]byte
}

func storedDKIMHashes(rsaPriv, edPriv []byte) [2][sha256.Size]byte {
	return [2][sha256.Size]byte{sha256.Sum256(rsaPriv), sha256.Sum256(edPriv)}
}

// GenerateDKIMKeys generates a new dual DKIM keypair with the given base selector.
// RSA selector = selector + "r", Ed25519 selector = selector + "e".
func GenerateDKIMKeys(selector string) (*DKIMKeys, error) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	return &DKIMKeys{
		Selector: selector,
		RSAPriv:  rsaKey,
		EdPriv:   edKey,
	}, nil
}

// DKIMKeysFromStored reconstructs a DKIMKeys from the PKCS8-encoded
// private key bytes that the relay persists in member_domains. Used by
// callers that need to derive the public TXT records (RSADNSRecord /
// EdDNSRecord) from stored material — for example the per-domain UI
// page rendering DKIM records so a member can re-publish DNS without
// losing their copy.
//
// Errors propagate the underlying x509 parse error so callers can
// distinguish "stored bytes are corrupt" from "stored bytes are empty"
// (the empty-bytes case is the caller's responsibility — they typically
// branch on len(rsaPriv) == 0 and skip rendering).
func DKIMKeysFromStored(selector string, rsaPriv, edPriv []byte) (*DKIMKeys, error) {
	rsaAny, err := x509.ParsePKCS8PrivateKey(rsaPriv)
	if err != nil {
		return nil, fmt.Errorf("parse RSA key: %w", err)
	}
	rsaKey, ok := rsaAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("stored RSA key wrong type: %T", rsaAny)
	}

	edAny, err := x509.ParsePKCS8PrivateKey(edPriv)
	if err != nil {
		return nil, fmt.Errorf("parse Ed25519 key: %w", err)
	}
	edKey, ok := edAny.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("stored Ed25519 key wrong type: %T", edAny)
	}

	return &DKIMKeys{
		Selector: selector,
		RSAPriv:  rsaKey,
		EdPriv:   edKey,
		stored:   storedDKIMHashes(rsaPriv, edPriv),
	}, nil
}

// RSASelectorName returns the full RSA selector name (base + "r").
func (k *DKIMKeys) RSASelectorName() string {
	return k.Selector + "r"
}

// EdSelectorName returns the full Ed25519 selector name (base + "e").
func (k *DKIMKeys) EdSelectorName() string {
	return k.Selector + "e"
}

// RSADNSRecord returns the DNS TXT record value for the RSA public key.
func (k *DKIMKeys) RSADNSRecord() string {
	pub, err := x509.MarshalPKIXPublicKey(&k.RSAPriv.PublicKey)
	if err != nil {
		panic("marshal RSA public key: " + err.Error())
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
}

// EdDNSRecord returns the DNS TXT record value for the Ed25519 public key.
func (k *DKIMKeys) EdDNSRecord() string {
	pub := k.EdPriv.Public().(ed25519.PublicKey)
	return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
}

// txtCharStringMax is the maximum length of a single DNS character-string
// per RFC 4408. A TXT record value longer than this MUST be published as
// multiple adjacent quoted strings so every provider accepts it.
const txtCharStringMax = 255

// SplitTXTRecord splits a DNS TXT record value into 255-byte chunks, each
// wrapped in double quotes and joined by a single space, as required by
// RFC 4408 for character-strings longer than 255 bytes. A DKIM RSA-2048
// public key produces a "v=DKIM1; k=rsa; p=<base64>" value well over 255
// bytes; many DNS providers reject or silently truncate a single >255-char
// string, so the value shown to members for copy-paste must already be
// split.
//
// Values at or under 255 bytes are returned as-is (no quotes added) so
// callers that wrap short values in quotes for zone-file output are not
// double-quoted. Only values strictly longer than 255 bytes are split.
func SplitTXTRecord(value string) string {
	if len(value) <= txtCharStringMax {
		return value
	}
	var chunks []string
	for i := 0; i < len(value); i += txtCharStringMax {
		end := i + txtCharStringMax
		if end > len(value) {
			end = len(value)
		}
		chunks = append(chunks, `"`+value[i:end]+`"`)
	}
	return strings.Join(chunks, " ")
}

// signedHeaderKeys is the header set covered by every DKIM signature the
// relay produces. `feedback-id` is included so receiving MTAs (Gmail in
// particular) treat the Feedback-ID header as authenticated for FBL routing.
// `list-unsubscribe` + `list-unsubscribe-post` are required for Gmail's
// one-click compliance. `dkim-signature` is only added to RSA (the outer)
// signatures so the RSA signature covers the stacked Ed25519 signature;
// adding it to the inner Ed25519 signature would create a chicken-and-egg
// problem since there's no prior signature to cover.
var signedHeaderKeysEd = []string{
	"from", "to", "subject", "date", "message-id",
	"content-type", "mime-version",
	"list-unsubscribe", "list-unsubscribe-post",
	"x-atmos-member-did",
	"feedback-id",
}

var signedHeaderKeysRSA = []string{
	"from", "to", "subject", "date", "message-id",
	"content-type", "mime-version", "dkim-signature",
	"list-unsubscribe", "list-unsubscribe-post",
	"x-atmos-member-did",
	"feedback-id",
}

// DKIMSigner signs messages with dual DKIM signatures.
type DKIMSigner struct {
	keys   *DKIMKeys
	domain string
}

// NewDKIMSigner creates a signer for the given keys and domain.
func NewDKIMSigner(keys *DKIMKeys, domain string) *DKIMSigner {
	return &DKIMSigner{keys: keys, domain: domain}
}

// Sign reads a message from r and returns it with two DKIM-Signature headers prepended
// (Ed25519 first, then RSA — so RSA appears first in the final message since each
// prepends to the top).
func (s *DKIMSigner) Sign(r io.Reader) ([]byte, error) {
	msgBytes, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}
	return s.signBytes(msgBytes)
}

// signBytes is the internal signing entry point; takes an already-buffered
// message so callers can chain signers without a double-read.
func (s *DKIMSigner) signBytes(msgBytes []byte) ([]byte, error) {
	// Sign with Ed25519 first (will be second header in output).
	edOpts := &dkim.SignOptions{
		Domain:     s.domain,
		Selector:   s.keys.EdSelectorName(),
		Signer:     s.keys.EdPriv,
		Hash:       crypto.SHA256,
		HeaderKeys: signedHeaderKeysEd,
	}

	var edBuf bytes.Buffer
	if err := dkim.Sign(&edBuf, bytes.NewReader(msgBytes), edOpts); err != nil {
		return nil, fmt.Errorf("Ed25519 DKIM sign: %w", err)
	}

	// Sign with RSA on top of the Ed25519-signed message
	rsaOpts := &dkim.SignOptions{
		Domain:     s.domain,
		Selector:   s.keys.RSASelectorName(),
		Signer:     s.keys.RSAPriv,
		Hash:       crypto.SHA256,
		HeaderKeys: signedHeaderKeysRSA,
	}

	var rsaBuf bytes.Buffer
	if err := dkim.Sign(&rsaBuf, bytes.NewReader(edBuf.Bytes()), rsaOpts); err != nil {
		return nil, fmt.Errorf("RSA DKIM sign: %w", err)
	}

	return rsaBuf.Bytes(), nil
}

// DualDomainSigner wraps a primary (member-domain, required for DMARC
// alignment) and an operator (atmos.email) signer. Signing order is
// primary-first, then operator on top — so the final message carries:
//
//	DKIM-Signature: … d=atmos.email          … a=rsa-sha256     (operator, outer)
//	DKIM-Signature: … d=atmos.email          … a=ed25519-sha256 (operator, outer)
//	DKIM-Signature: … d=member.example       … a=rsa-sha256     (member, inner)
//	DKIM-Signature: … d=member.example       … a=ed25519-sha256 (member, inner)
//
// Four signatures total (2 algorithms × 2 domains). The member signature
// provides DMARC alignment (d=member domain matches From: header domain);
// the operator signature is what Microsoft JMRP and Yahoo CFL use to route
// FBL complaints back to a single operator registration — covering all
// member domains without per-member FBL enrollment.
type DualDomainSigner struct {
	primary  *DKIMSigner
	operator *DKIMSigner
	// requireOperator records that the caller intended a full dual-domain
	// signature (four sigs). When true and operator is nil, Sign fails closed
	// instead of silently emitting a member-only (two-sig) message — which
	// would drop the operator d=atmos.email pair that FBL routing depends on.
	requireOperator bool
}

// NewDualDomainSigner constructs a dual-domain signer. If operatorKeys is nil
// or operatorDomain is empty, it falls back to single-domain signing (useful
// for tests and local dev where the operator key hasn't been provisioned yet).
//
// This is the lenient constructor: a missing operator configuration silently
// degrades to member-only signing. Production code paths that always provision
// operator keys should use NewDualDomainSignerStrict so a missing operator key
// or domain fails closed rather than silently shipping under-signed mail.
func NewDualDomainSigner(memberKeys, operatorKeys *DKIMKeys, memberDomain, operatorDomain string) *DualDomainSigner {
	s := &DualDomainSigner{
		primary: NewDKIMSigner(memberKeys, memberDomain),
	}
	if operatorKeys != nil && operatorDomain != "" {
		s.operator = NewDKIMSigner(operatorKeys, operatorDomain)
	}
	return s
}

// NewDualDomainSignerStrict is like NewDualDomainSigner but requires a full
// dual-domain (four-signature) message. If operatorKeys is nil or
// operatorDomain is empty, the returned signer's Sign returns an error rather
// than silently degrading to a member-only signature. Use this on the
// production submission path, where operator keys are always loaded (fail-fast
// at boot) and a missing operator signature is a defect, not a
// graceful-degradation case.
func NewDualDomainSignerStrict(memberKeys, operatorKeys *DKIMKeys, memberDomain, operatorDomain string) *DualDomainSigner {
	s := NewDualDomainSigner(memberKeys, operatorKeys, memberDomain, operatorDomain)
	s.requireOperator = true
	return s
}

// Sign applies the primary signature first, then the operator signature.
func (s *DualDomainSigner) Sign(r io.Reader) ([]byte, error) {
	msgBytes, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}
	if s.operator == nil && s.requireOperator {
		// Defense-in-depth: the caller required dual-domain signing, but the
		// operator signer is not configured. Refuse rather than ship a message
		// missing the operator d=atmos.email signature pair.
		return nil, fmt.Errorf("dual-domain signing required but operator DKIM keys are nil")
	}
	primarySigned, err := s.primary.signBytes(msgBytes)
	if err != nil {
		return nil, err
	}
	if s.operator == nil {
		return primarySigned, nil
	}
	return s.operator.signBytes(primarySigned)
}

// FeedbackIDHeader returns a fully-formatted Feedback-ID header line
// (including the "Feedback-ID: " prefix and CRLF terminator), ready to be
// prepended to an outbound message before DKIM signing.
//
// Format: <category>:<member_did>:<member_domain>:comail
//
// The trailing "comail" token is the fixed mailer identifier
// registered with Gmail Postmaster Tools — it's what lets Gmail route FBL
// complaints back to this relay operator regardless of which member domain
// the mail was sent from.
//
// Per RFC 6591 / Gmail docs the Feedback-ID is not expected to contain
// whitespace or colons in the variable portion; we sanitize defensively
// so an odd DID or domain can't break downstream parsing.
func FeedbackIDHeader(category, memberDID, memberDomain string) string {
	if category == "" {
		category = "transactional"
	}
	return "Feedback-ID: " + sanitizeFBIDPart(category) +
		":" + sanitizeFBIDPart(memberDID) +
		":" + sanitizeFBIDPart(memberDomain) +
		":comail\r\n"
}

// sanitizeFBIDPart strips characters that would corrupt the colon-delimited
// Feedback-ID format or introduce header-injection risk. Allowed: ASCII
// alphanumerics, dot, hyphen, underscore. Everything else becomes "-".
func sanitizeFBIDPart(s string) string {
	if s == "" {
		return "unknown"
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '.', c == '-', c == '_':
			out = append(out, c)
		default:
			out = append(out, '-')
		}
	}
	return string(out)
}

// PrependFeedbackID inserts a Feedback-ID header at the top of raw message
// bytes. It must be called BEFORE DKIM signing so the header is covered by
// both the primary and operator signatures — an unsigned Feedback-ID would
// not be trusted by receiving MTAs for FBL routing.
func PrependFeedbackID(data []byte, category, memberDID, memberDomain string) []byte {
	hdr := FeedbackIDHeader(category, memberDID, memberDomain)
	out := make([]byte, 0, len(hdr)+len(data))
	out = append(out, hdr...)
	out = append(out, data...)
	return out
}
