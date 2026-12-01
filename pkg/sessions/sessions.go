// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sessions signs purpose-bound, expiring browser sessions. Member
// sessions support HMAC and Ed25519; operator sessions use a separate Ed25519
// key. Consumers of asymmetric sessions receive only a public verification key.
package sessions

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// FlowType is a signed purpose claim checked during verification. Tokens
// issued for one flow cannot authenticate a different flow.
type FlowType string

const (
	// FlowEnrollAuth carries the OAuth-verified DID for account and enrollment
	// requests. Callers still enforce member status and domain ownership.
	FlowEnrollAuth FlowType = "enroll-auth"

	// FlowRecovery carries the verified DID and recovery domain. Callers
	// enforce the authorization needed by each recovery operation.
	FlowRecovery FlowType = "recovery"

	// FlowSignupAttest carries the verified DID and handle from signup OAuth
	// to contact submission. It cannot authenticate account or enrollment
	// requests, and avoids trusting a submitted DID.
	FlowSignupAttest FlowType = "signup-attest"

	// FlowOperator identifies an operator session. Callers must check
	// operator roles on every request; member flow tokens cannot substitute.
	FlowOperator FlowType = "operator"

	// FlowWebmail remains for persisted audit records and old tokens.
	//
	// Deprecated: webmail login uses direct Bulwark SSO without this cookie;
	// new code must not use this flow.
	FlowWebmail FlowType = "webmail"

	// FlowInboxSignup carries the OAuth-verified DID to inbox provisioning.
	// Its distinct purpose prevents replay against signup or account routes.
	FlowInboxSignup FlowType = "inbox-signup"

	// FlowInboxSignupSupport replaces FlowInboxSignup after an inbox is
	// successfully claimed. It authorizes exactly one optional support-intent
	// submission, then becomes a normal FlowEnrollAuth account session.
	FlowInboxSignupSupport FlowType = "inbox-signup-support"

	// FlowSpacesOnboarding is a short-lived, UA-bound carry used only between
	// the verified webmail OAuth callback and the fixed broker return at
	// /webmail/login. It cannot authenticate account, signup, recovery, or
	// operator surfaces and contains no provider credential or OAuth state.
	FlowSpacesOnboarding FlowType = "spaces-onboarding"

	// FlowConsoleHandoff identifies the console login handoff ticket, not an
	// account cookie. Redemption must consume its JWT ID and compare the nonce
	// hash with the browser's login cookie before issuing FlowEnrollAuth.
	FlowConsoleHandoff FlowType = "console-handoff"
)

// Require an HMAC key at least as long as the SHA-256 digest.
const minSecretBytes = 32

// Claims carries a session's purpose, identity and optional flow data.
// Short custom claim names keep cookie payloads small.
type Claims struct {
	// DID is the verified atproto identity, stored in the sub claim.
	DID string `json:"sub"`

	// Handle is optional and may change; DID carries the stable identity.
	Handle string `json:"h,omitempty"`

	// Domain carries recovery context and is empty for enrollment sessions.
	Domain string `json:"d,omitempty"`

	// UAHash is the hex SHA-256 of the User-Agent. Verification requires the
	// same value; identical User-Agent strings share a hash.
	UAHash string `json:"ua"`

	// Flow is the signed session purpose.
	Flow string `json:"flow"`

	// NonceHash carries the console login nonce hash. The handoff handler
	// compares it with the browser cookie in constant time; Verify returns
	// the claim without checking the nonce or enforcing consumption.
	NonceHash string `json:"nh,omitempty"`

	// PDSOrigin is the exact resource-server origin verified by the OAuth
	// callback. It is carried only by FlowSpacesOnboarding so the fixed broker
	// return can re-check the same provider without resolving or guessing it.
	PDSOrigin string `json:"pds,omitempty"`

	// TargetOrigin and SessionFlow bind the fixed console handoff to its
	// destination and the privilege of the source account cookie.
	TargetOrigin string `json:"to,omitempty"`
	SessionFlow  string `json:"sf,omitempty"`
	// SessionExpiresAt preserves the source cookie's remaining lifetime when
	// Relay upgrades a legacy HMAC cookie to an Ed25519 cookie.
	SessionExpiresAt *jwt.NumericDate `json:"sx,omitempty"`

	jwt.RegisteredClaims
}

// Issuer signs session tokens with its configured algorithm.
type Issuer struct {
	key    any
	method jwt.SigningMethod
	ttl    time.Duration
	now    func() time.Time // injectable for tests
}

// NewIssuer constructs an Issuer with the given HMAC secret and
// lifetime. Returns an error if the secret is too short.
func NewIssuer(secret []byte, ttl time.Duration) (*Issuer, error) {
	if len(secret) < minSecretBytes {
		return nil, fmt.Errorf("session secret must be at least %d bytes, got %d", minSecretBytes, len(secret))
	}
	if ttl <= 0 {
		return nil, errors.New("session ttl must be positive")
	}
	return &Issuer{key: append([]byte(nil), secret...), method: jwt.SigningMethodHS256, ttl: ttl, now: time.Now}, nil
}

// Issue mints a JWT bound to (did, handle, domain, userAgent, flow).
// handle and domain may be empty depending on the flow.
func (i *Issuer) Issue(did, handle, domain, userAgent string, flow FlowType) (string, error) {
	return i.issueWithTTL(did, handle, domain, userAgent, flow, i.ttl)
}

// IssueWithTTL overrides the issuer lifetime in the JWT exp claim. Cookie
// MaxAge alone does not limit how long a copied JWT can verify.
func (i *Issuer) IssueWithTTL(did, handle, domain, userAgent string, flow FlowType, ttl time.Duration) (string, error) {
	return i.issueWithTTL(did, handle, domain, userAgent, flow, ttl)
}

// IssueWithTTLAndJTI mints a short-lived, UA-bound token with a random JWT ID
// for callers that enforce true single-use redemption but do not need a
// separate browser nonce claim.
func (i *Issuer) IssueWithTTLAndJTI(did, handle, domain, userAgent string, flow FlowType, ttl time.Duration) (string, error) {
	return i.issueWithTTLAndJTI(did, handle, domain, userAgent, flow, ttl, "", "")
}

// IssueSpacesOnboarding validates an exact HTTPS PDS origin and includes
// a random JWT ID for caller-enforced single-use redemption. Its flow is
// fixed so provider metadata cannot be issued under another purpose.
func (i *Issuer) IssueSpacesOnboarding(did, handle, pdsOrigin, userAgent string, ttl time.Duration) (string, error) {
	parsed, err := url.Parse(pdsOrigin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("exact HTTPS PDS origin is required")
	}
	return i.issueWithTTLAndJTI(did, handle, "", userAgent, FlowSpacesOnboarding, ttl, "", pdsOrigin)
}

// IssueWithTTLAndNonce requires a nonempty nonce hash and includes a random
// JWT ID. Console redemption must consume that ID and compare the nonce
// hash with the browser cookie; neither check happens in this package.
func (i *Issuer) IssueWithTTLAndNonce(did, handle, domain, userAgent string, flow FlowType, ttl time.Duration, nonceHash string) (string, error) {
	if nonceHash == "" {
		return "", errors.New("nonce-hash is required")
	}
	return i.issueWithTTLAndJTI(did, handle, domain, userAgent, flow, ttl, nonceHash, "")
}

// IssueConsoleHandoff creates the fixed, one-minute browser handoff used by
// the console. It carries the exact destination and source session purpose so
// redemption cannot redirect a ticket or upgrade recovery into an account
// session.
func (i *Issuer) IssueConsoleHandoff(
	did, handle, domain, userAgent string,
	sessionFlow FlowType, sessionExpiresAt time.Time,
	targetOrigin, nonceHash string, ttl time.Duration,
) (string, error) {
	if userAgent == "" {
		return "", errors.New("user-agent is required for ua-binding")
	}
	if sessionFlow != FlowEnrollAuth && sessionFlow != FlowRecovery {
		return "", errors.New("console handoff source flow is not allowed")
	}
	if !sessionExpiresAt.After(i.now()) {
		return "", errors.New("source session is expired")
	}
	if err := validateHTTPSOrigin(targetOrigin); err != nil {
		return "", err
	}
	decodedNonce, err := base64.RawURLEncoding.DecodeString(nonceHash)
	if err != nil || len(decodedNonce) != sha256.Size {
		return "", errors.New("valid nonce hash is required")
	}
	if did == "" || ttl <= 0 {
		return "", errors.New("did and positive ttl are required")
	}
	jti, err := randomJTI()
	if err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	now := i.now()
	claims := Claims{
		DID:              did,
		Handle:           handle,
		Domain:           domain,
		UAHash:           hashUA(userAgent),
		Flow:             string(FlowConsoleHandoff),
		NonceHash:        nonceHash,
		TargetOrigin:     targetOrigin,
		SessionFlow:      string(sessionFlow),
		SessionExpiresAt: jwt.NewNumericDate(sessionExpiresAt),
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			ID:        jti,
		},
	}
	return jwt.NewWithClaims(i.method, claims).SignedString(i.key)
}

func validateHTTPSOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("exact HTTPS origin is required")
	}
	return nil
}

func (i *Issuer) issueWithTTLAndJTI(
	did, handle, domain, userAgent string,
	flow FlowType,
	ttl time.Duration,
	nonceHash, pdsOrigin string,
) (string, error) {
	if did == "" {
		return "", errors.New("did is required")
	}
	if flow == "" {
		return "", errors.New("flow is required")
	}
	if userAgent == "" {
		return "", errors.New("user-agent is required for ua-binding")
	}
	if ttl <= 0 {
		return "", errors.New("ttl must be positive")
	}
	jti, err := randomJTI()
	if err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	now := i.now()
	claims := Claims{
		DID:       did,
		Handle:    handle,
		Domain:    domain,
		UAHash:    hashUA(userAgent),
		Flow:      string(flow),
		NonceHash: nonceHash,
		PDSOrigin: pdsOrigin,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(i.method, claims)
	return tok.SignedString(i.key)
}

func (i *Issuer) issueWithTTL(did, handle, domain, userAgent string, flow FlowType, ttl time.Duration) (string, error) {
	if did == "" {
		return "", errors.New("did is required")
	}
	if flow == "" {
		return "", errors.New("flow is required")
	}
	if userAgent == "" {
		return "", errors.New("user-agent is required for ua-binding")
	}
	if ttl <= 0 {
		return "", errors.New("ttl must be positive")
	}
	now := i.now()
	claims := Claims{
		DID:    did,
		Handle: handle,
		Domain: domain,
		UAHash: hashUA(userAgent),
		Flow:   string(flow),
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(i.method, claims)
	return tok.SignedString(i.key)
}

// Verifier checks signature, expiry, User-Agent and session purpose.
type Verifier struct {
	legacy *Verifier
	key    any
	method jwt.SigningMethod
	now    func() time.Time
}

// NewVerifier constructs a Verifier with the given HMAC secret. Same
// minimum-length guard as NewIssuer.
func NewVerifier(secret []byte) (*Verifier, error) {
	if len(secret) < minSecretBytes {
		return nil, fmt.Errorf("session secret must be at least %d bytes, got %d", minSecretBytes, len(secret))
	}
	return &Verifier{key: append([]byte(nil), secret...), method: jwt.SigningMethodHS256, now: time.Now}, nil
}

// Verified is the parsed, validated session content.
type Verified struct {
	DID       string
	Handle    string
	Domain    string
	Flow      FlowType
	PDSOrigin string
	// ExpiresAt carries the required JWT exp claim for caller-managed refresh.
	ExpiresAt time.Time
	// JTI is an optional replay key from the jti claim. Callers enforce
	// single-use redemption; Verify does not consume it.
	JTI string
	// NonceHash is returned for caller-enforced login-CSRF binding.
	NonceHash        string
	TargetOrigin     string
	SessionFlow      FlowType
	SessionExpiresAt time.Time
}

// Verify requires the configured signing algorithm, a valid signature and
// expiry, matching User-Agent and flow, and a nonempty DID. Treat any error
// as an invalid session. Callers enforce authorization, nonce binding and
// replay consumption separately.
func (v *Verifier) Verify(cookieValue, userAgent string, expectFlow FlowType) (*Verified, error) {
	if userAgent == "" {
		return nil, errors.New("user-agent is required for ua-binding")
	}
	if cookieValue == "" {
		return nil, errors.New("empty cookie")
	}
	var c Claims
	_, err := jwt.ParseWithClaims(cookieValue, &c, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != v.method.Alg() {
			return nil, fmt.Errorf("unexpected alg %q", t.Method.Alg())
		}
		return v.key, nil
	},
		jwt.WithValidMethods([]string{v.method.Alg()}),
		jwt.WithTimeFunc(v.now),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		if v.legacy != nil {
			legacy := *v.legacy
			legacy.now = v.now
			return legacy.Verify(cookieValue, userAgent, expectFlow)
		}
		return nil, fmt.Errorf("parse jwt: %w", err)
	}
	if c.UAHash == "" || c.UAHash != hashUA(userAgent) {
		return nil, errors.New("user-agent mismatch")
	}
	if FlowType(c.Flow) != expectFlow {
		return nil, fmt.Errorf("flow mismatch: got %q want %q", c.Flow, expectFlow)
	}
	if c.DID == "" {
		return nil, errors.New("session missing did")
	}
	// Expiration is required above. Keep the nil guard when exposing it
	// so a future parser change cannot panic here.
	var exp time.Time
	if c.ExpiresAt != nil {
		exp = c.ExpiresAt.Time
	}
	var sessionExp time.Time
	if c.SessionExpiresAt != nil {
		sessionExp = c.SessionExpiresAt.Time
	}
	return &Verified{
		DID:              c.DID,
		Handle:           c.Handle,
		Domain:           c.Domain,
		Flow:             FlowType(c.Flow),
		ExpiresAt:        exp,
		JTI:              c.ID,
		NonceHash:        c.NonceHash,
		PDSOrigin:        c.PDSOrigin,
		TargetOrigin:     c.TargetOrigin,
		SessionFlow:      FlowType(c.SessionFlow),
		SessionExpiresAt: sessionExp,
	}, nil
}

func hashUA(ua string) string {
	h := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(h[:])
}

// randomJTI returns 32 random bytes as hex for caller-managed replay keys.
func randomJTI() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
