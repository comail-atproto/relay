// SPDX-License-Identifier: AGPL-3.0-or-later

// Package serviceauth verifies atproto service-auth JWTs.
//
// Apps mint short-lived service-auth JWTs via com.atproto.server.getServiceAuth
// on their PDS and present them to comail endpoints.  This package is the
// verification primitive only; callers supply issuer resolution and a durable
// single-use token store.
//
// # JWT contract
//
//   - Header alg: ES256K (secp256k1) or ES256 (P-256).  All others, including
//     "none", are rejected.
//   - Payload claims:
//     iss — required; the app's DID (did:plc or did:web).
//     aud — required; must equal the configured expectedAud.
//     exp — required; reject if expired (allow 30s clock skew); reject if
//     more than 24 h in the future.
//     iat — if present, reject if more than 30s in the future.
//     lxm — required; must equal the expectedLxm argument passed to Verify.
//     jti — required; durably consumed after signature verification.
//   - Signature: verified against the iss DID's #atproto signing key from its
//     DID document, encoded in multikey format.
package serviceauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// Sentinel errors — callers may use errors.Is or the IsErr* helpers to map
// each failure class to a precise XRPC error response.
var (
	ErrBadAlg          = errors.New("serviceauth: unsupported or missing JWT algorithm")
	ErrExpired         = errors.New("serviceauth: token time claim invalid or out of range")
	ErrWrongAud        = errors.New("serviceauth: audience mismatch")
	ErrWrongLxm        = errors.New("serviceauth: lxm mismatch or missing")
	ErrReplayedJTI     = errors.New("serviceauth: jti missing or already seen")
	ErrUnresolvableDID = errors.New("serviceauth: could not resolve issuer DID")
	ErrBadSignature    = errors.New("serviceauth: signature verification failed")
)

// IsErrBadAlg reports whether err is (or wraps) ErrBadAlg.
func IsErrBadAlg(err error) bool { return errors.Is(err, ErrBadAlg) }

// IsErrExpired reports whether err is (or wraps) ErrExpired.
func IsErrExpired(err error) bool { return errors.Is(err, ErrExpired) }

// IsErrWrongAud reports whether err is (or wraps) ErrWrongAud.
func IsErrWrongAud(err error) bool { return errors.Is(err, ErrWrongAud) }

// IsErrWrongLxm reports whether err is (or wraps) ErrWrongLxm.
func IsErrWrongLxm(err error) bool { return errors.Is(err, ErrWrongLxm) }

// IsErrReplayedJTI reports whether err is (or wraps) ErrReplayedJTI.
func IsErrReplayedJTI(err error) bool { return errors.Is(err, ErrReplayedJTI) }

// IsErrUnresolvableDID reports whether err is (or wraps) ErrUnresolvableDID.
func IsErrUnresolvableDID(err error) bool { return errors.Is(err, ErrUnresolvableDID) }

// IsErrBadSignature reports whether err is (or wraps) ErrBadSignature.
func IsErrBadSignature(err error) bool { return errors.Is(err, ErrBadSignature) }

// Claims holds the verified JWT payload fields.
type Claims struct {
	Issuer   string
	Audience string
	Lxm      string
	JTI      string
	Exp      time.Time
}

// ReplayStore atomically consumes an issuer's token ID until its expiry.
// Implementations must reject expiry after acquiring any storage lock, retain
// claims across restarts, and reject storage errors.
type ReplayStore interface {
	ConsumeServiceAuthToken(ctx context.Context, issuer, jti string, expiresAt time.Time) (bool, error)
}

// Verifier verifies atproto service-auth JWTs.
type Verifier struct {
	expectedAud string
	resolver    DIDResolver
	replayStore ReplayStore
}

const (
	clockSkew    = 30 * time.Second
	maxExpFuture = 24 * time.Hour
	algES256K    = "ES256K"
	algES256     = "ES256"
)

// NewVerifier creates a Verifier.
//
//   - expectedAud is the DID of this service (comail); tokens with a different
//     aud are rejected.
//   - resolver is used to fetch DID documents.  Pass an HTTPDIDResolver for
//     production; inject a fixture for tests.
//   - replayStore must retain consumed token IDs across service restarts.
func NewVerifier(expectedAud string, resolver DIDResolver, replayStore ReplayStore) *Verifier {
	return &Verifier{
		expectedAud: expectedAud,
		resolver:    resolver,
		replayStore: replayStore,
	}
}

// Verify parses and fully validates a compact JWT service-auth token.
// expectedLxm must equal the token's lxm claim.
//
// On success, the verified Claims are returned after the issuer/JTI claim is
// committed. Invalid signatures never consume a token ID.
func (v *Verifier) Verify(ctx context.Context, tokenString, expectedLxm string) (*Claims, error) {
	return v.verify(ctx, tokenString, expectedLxm, "")
}

// VerifyForIssuer requires the permitted issuer before DID resolution or replay
// consumption. Matching claims still require full signature verification.
func (v *Verifier) VerifyForIssuer(ctx context.Context, tokenString, expectedLxm, expectedIssuer string) (*Claims, error) {
	if expectedIssuer == "" {
		return nil, errors.New("serviceauth: permitted issuer required")
	}
	return v.verify(ctx, tokenString, expectedLxm, expectedIssuer)
}

func (v *Verifier) verify(ctx context.Context, tokenString, expectedLxm, expectedIssuer string) (*Claims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed compact JWT", ErrBadAlg)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode header: %v", ErrBadAlg, err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: JSON decode header: %v", ErrBadAlg, err)
	}

	if header.Alg != algES256K && header.Alg != algES256 {
		return nil, fmt.Errorf("%w: got %q", ErrBadAlg, header.Alg)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode claims: %v", ErrBadAlg, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(claimsBytes, &raw); err != nil {
		return nil, fmt.Errorf("%w: JSON decode claims: %v", ErrBadAlg, err)
	}

	iss, _ := raw["iss"].(string)
	if iss == "" {
		return nil, fmt.Errorf("%w: iss claim missing or not a string", ErrUnresolvableDID)
	}
	if expectedIssuer != "" && iss != expectedIssuer {
		return nil, errors.New("serviceauth: issuer mismatch")
	}

	aud, _ := raw["aud"].(string)
	if aud == "" {
		return nil, fmt.Errorf("%w: aud claim missing or not a string", ErrWrongAud)
	}
	if aud != v.expectedAud {
		return nil, fmt.Errorf("%w: got %q", ErrWrongAud, aud)
	}

	lxm, _ := raw["lxm"].(string)
	if lxm == "" {
		return nil, fmt.Errorf("%w: lxm claim missing or not a string", ErrWrongLxm)
	}
	if lxm != expectedLxm {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrWrongLxm, lxm, expectedLxm)
	}

	expVal, hasExp := raw["exp"]
	if !hasExp {
		return nil, fmt.Errorf("%w: exp claim missing", ErrExpired)
	}
	expFloat, ok := toFloat64(expVal)
	if !ok {
		return nil, fmt.Errorf("%w: exp claim not a number", ErrExpired)
	}
	expTime := time.Unix(int64(expFloat), 0)
	now := time.Now()
	if now.After(expTime.Add(clockSkew)) {
		return nil, fmt.Errorf("%w: token has expired", ErrExpired)
	}
	if expTime.After(now.Add(maxExpFuture)) {
		return nil, fmt.Errorf("%w: exp is more than 24h in the future", ErrExpired)
	}

	if iatVal, hasIat := raw["iat"]; hasIat {
		iatFloat, ok := toFloat64(iatVal)
		if !ok {
			return nil, fmt.Errorf("%w: iat claim not a number", ErrExpired)
		}
		iatTime := time.Unix(int64(iatFloat), 0)
		if iatTime.After(now.Add(clockSkew)) {
			return nil, fmt.Errorf("%w: iat is more than 30s in the future", ErrExpired)
		}
	}

	jti, _ := raw["jti"].(string)
	if jti == "" {
		return nil, fmt.Errorf("%w: jti claim missing or empty", ErrReplayedJTI)
	}

	doc, err := v.resolver.ResolveDIDDocument(ctx, iss)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnresolvableDID, err)
	}

	pubKeyMultibase, err := atprotoSigningKey(doc, iss)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnresolvableDID, err)
	}

	pubKey, err := atcrypto.ParsePublicMultibase(pubKeyMultibase)
	if err != nil {
		return nil, fmt.Errorf("%w: parse public key: %v", ErrBadSignature, err)
	}

	// Bind the JWT header `alg` to the resolved key's curve. The header alg
	// alone is not authoritative — verification uses whatever key the DID
	// document supplies — so without this check a token declaring alg=ES256
	// while signed with secp256k1 (or vice versa) would verify, an
	// alg-confusion footgun. Require ES256K⇔secp256k1 and ES256⇔P-256.
	var wantAlg string
	switch pubKey.(type) {
	case *atcrypto.PublicKeyK256:
		wantAlg = algES256K
	case *atcrypto.PublicKeyP256:
		wantAlg = algES256
	default:
		return nil, fmt.Errorf("%w: unsupported issuer key type %T", ErrBadAlg, pubKey)
	}
	if header.Alg != wantAlg {
		return nil, fmt.Errorf("%w: header alg %q does not match issuer key curve (want %q)", ErrBadAlg, header.Alg, wantAlg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode signature: %v", ErrBadSignature, err)
	}

	signingInput := parts[0] + "." + parts[1]
	if err := pubKey.HashAndVerifyLenient([]byte(signingInput), sigBytes); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}

	// Resolution and signature verification can outlast the token's lifetime.
	if time.Now().After(expTime.Add(clockSkew)) {
		return nil, fmt.Errorf("%w: token expired during verification", ErrExpired)
	}

	if v.replayStore == nil {
		return nil, errors.New("serviceauth: replay store unavailable")
	}
	fresh, err := v.replayStore.ConsumeServiceAuthToken(ctx, iss, jti, expTime.Add(clockSkew))
	if err != nil {
		return nil, fmt.Errorf("serviceauth: consume token: %w", err)
	}
	if !fresh {
		return nil, ErrReplayedJTI
	}

	return &Claims{
		Issuer:   iss,
		Audience: aud,
		Lxm:      lxm,
		JTI:      jti,
		Exp:      expTime,
	}, nil
}

// atprotoSigningKey extracts the publicKeyMultibase from the verificationMethod
// whose ID ends in "#atproto" and whose Type is "Multikey".
func atprotoSigningKey(doc *DIDDocument, did string) (string, error) {
	target := did + "#atproto"
	for _, vm := range doc.VerificationMethod {
		if vm.ID == target && vm.Type == "Multikey" && vm.PublicKeyMultibase != "" {
			return vm.PublicKeyMultibase, nil
		}
	}
	return "", fmt.Errorf("no #atproto Multikey found in DID document for %s", did)
}

// toFloat64 coerces a JSON-decoded number value (float64 or json.Number) to
// float64.  Returns false when the value is neither.
func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
