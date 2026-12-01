// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// OperatorPublicKeyFile is provisioned by the host before application updates.
// It contains no signing material and may be read by each session consumer.
const OperatorPublicKeyFile = "/etc/comail/operator-session-public.pem"

// NewEd25519Issuer keeps signing authority separate from session verification.
func NewEd25519Issuer(key ed25519.PrivateKey, ttl time.Duration) (*Issuer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 session signing key")
	}
	if ttl <= 0 {
		return nil, errors.New("session ttl must be positive")
	}
	return &Issuer{key: append(ed25519.PrivateKey(nil), key...), method: jwt.SigningMethodEdDSA, ttl: ttl, now: time.Now}, nil
}

// NewEd25519Verifier accepts only EdDSA signatures, with no HMAC fallback.
func NewEd25519Verifier(key ed25519.PublicKey) (*Verifier, error) {
	if len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 session verification key")
	}
	return &Verifier{key: append(ed25519.PublicKey(nil), key...), method: jwt.SigningMethodEdDSA, now: time.Now}, nil
}

func LoadEd25519Issuer(path string, ttl time.Duration) (*Issuer, error) {
	key, err := loadEd25519PrivateKey(path)
	if err != nil {
		return nil, err
	}
	return NewEd25519Issuer(key, ttl)
}

// LoadEd25519KeyPair loads the authority key and derives its public verifier.
func LoadEd25519KeyPair(path string, ttl time.Duration) (*Issuer, *Verifier, error) {
	key, err := loadEd25519PrivateKey(path)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := NewEd25519Issuer(key, ttl)
	if err != nil {
		return nil, nil, err
	}
	verifier, err := NewEd25519Verifier(key.Public().(ed25519.PublicKey))
	return issuer, verifier, err
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := readSessionKey(path)
	if err != nil {
		return nil, err
	}
	key, err := jwt.ParseEdPrivateKeyFromPEM(data)
	if err != nil {
		return nil, errors.New("invalid Ed25519 session private key PEM")
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("session signing key must be Ed25519")
	}
	return private, nil
}

func LoadEd25519Verifier(path string) (*Verifier, error) {
	data, err := readSessionKey(path)
	if err != nil {
		return nil, err
	}
	key, err := jwt.ParseEdPublicKeyFromPEM(data)
	if err != nil {
		return nil, errors.New("invalid Ed25519 session public key PEM")
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("session verification key must be Ed25519")
	}
	return NewEd25519Verifier(public)
}

func readSessionKey(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open session key file")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return nil, errors.New("cannot read session key file")
	}
	return data, nil
}
