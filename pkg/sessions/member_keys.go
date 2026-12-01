// SPDX-License-Identifier: AGPL-3.0-or-later
package sessions

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"time"
)

// MemberPublicKey derives verification material without exporting the member
// signing secret. The context keeps this key separate from other HMAC uses.
func MemberPublicKey(secret []byte) ed25519.PublicKey {
	seed := sha256.Sum256(append([]byte("comail-member-session-ed25519-v1\x00"), secret...))
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

// NewMemberVerifier accepts current Ed25519 member cookies and existing HMAC
// cookies. Public-key-only consumers use NewEd25519Verifier instead.
func NewMemberVerifier(secret []byte) (*Verifier, error) {
	if len(secret) < minSecretBytes {
		return nil, errors.New("member session secret is too short")
	}
	verifier, err := NewEd25519Verifier(MemberPublicKey(secret))
	if err != nil {
		return nil, err
	}
	verifier.legacy, err = NewVerifier(secret)
	return verifier, err
}

// NewMemberKeyPair always issues Ed25519; HMAC remains verification-only.
func NewMemberKeyPair(secret []byte, ttl time.Duration) (*Issuer, *Verifier, error) {
	if len(secret) < minSecretBytes {
		return nil, nil, errors.New("member session secret is too short")
	}
	seed := sha256.Sum256(append([]byte("comail-member-session-ed25519-v1\x00"), secret...))
	issuer, err := NewEd25519Issuer(ed25519.NewKeyFromSeed(seed[:]), ttl)
	if err != nil {
		return nil, nil, err
	}
	verifier, err := NewMemberVerifier(secret)
	return issuer, verifier, err
}
