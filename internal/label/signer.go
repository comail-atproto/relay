// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// secp256k1 curve order and half-order for low-S normalization.
var (
	secp256k1N, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	secp256k1HalfN = new(big.Int).Rsh(secp256k1N, 1)
)

// SignedLabel is the output of label signing, ready for storage.
type SignedLabel struct {
	Src     string
	URI     string
	Val     string
	Cts     string
	Neg     bool
	Sig     []byte
	RawCBOR []byte
}

// Signer creates and signs atproto labels with a secp256k1 key.
type Signer struct {
	key *secec.PrivateKey
	did string
	enc cbor.EncMode
}

// unsignedLabel is the CBOR structure for signing.
// CoreDetEncOptions sorts map keys by encoded length then lexicographic,
// which matches DAG-CBOR ordering for string keys.
type unsignedLabel struct {
	Cts string `cbor:"cts"`
	Neg bool   `cbor:"neg,omitempty"`
	Src string `cbor:"src"`
	Uri string `cbor:"uri"`
	Val string `cbor:"val"`
	Ver int64  `cbor:"ver"`
}

// GenerateKey creates a new secp256k1 private key and writes it to path as hex.
func GenerateKey(path string) error {
	key, err := secec.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	encoded := hex.EncodeToString(key.Bytes())
	return os.WriteFile(path, []byte(encoded+"\n"), 0600)
}

// NewSigner loads a secp256k1 private key from a hex-encoded file.
// The key file must have permissions no more permissive than 0600.
func NewSigner(keyPath string) (*Signer, error) {
	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("stat key: %w", err)
	}
	if mode := info.Mode().Perm(); !fsprivacy.Private(mode, 0o077) {
		return nil, fmt.Errorf("signing key %s has unsafe permissions %o (want 0600, got %o)", keyPath, mode, mode)
	}

	data, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("decode key hex: %w", err)
	}
	key, err := secec.NewPrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}

	// did:key from compressed public key with secp256k1-pub multicodec prefix (0xe7, 0x01)
	compressed := key.PublicKey().CompressedBytes()
	multicodec := append([]byte{0xe7, 0x01}, compressed...)
	did := "did:key:z" + base58.Encode(multicodec)

	enc, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, fmt.Errorf("cbor enc mode: %w", err)
	}

	return &Signer{key: key, did: did, enc: enc}, nil
}

// DID returns the labeler's did:key derived from the signing key.
func (s *Signer) DID() string {
	return s.did
}

// SignLabel creates a signed atproto label.
// The label is CBOR-encoded, SHA-256 hashed, and signed with secp256k1.
// The signature is 64 bytes in compact [R || S] format with low-S normalization.
func (s *Signer) SignLabel(src, uri, val, cts string, neg bool) (*SignedLabel, error) {
	ul := unsignedLabel{
		Src: src,
		Uri: uri,
		Val: val,
		Cts: cts,
		Ver: 1,
	}
	if neg {
		ul.Neg = true
	}

	raw, err := s.enc.Marshal(ul)
	if err != nil {
		return nil, fmt.Errorf("cbor encode: %w", err)
	}

	hash := sha256.Sum256(raw)
	derSig, err := s.key.Sign(nil, hash[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	compact, err := derToCompactLowS(derSig)
	if err != nil {
		return nil, fmt.Errorf("compact sig: %w", err)
	}

	return &SignedLabel{
		Src:     src,
		URI:     uri,
		Val:     val,
		Cts:     cts,
		Neg:     neg,
		Sig:     compact,
		RawCBOR: raw,
	}, nil
}

// derToCompactLowS converts an ASN.1 DER ECDSA signature to 64-byte compact
// [R || S] format with low-S normalization per atproto spec.
// If S > N/2, it is replaced with N - S.
func derToCompactLowS(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("unmarshal DER: %w", err)
	}

	// Low-S normalization: if S > N/2, replace with N - S
	if sig.S.Cmp(secp256k1HalfN) > 0 {
		sig.S.Sub(secp256k1N, sig.S)
	}

	compact := make([]byte, 64)
	sig.R.FillBytes(compact[:32])
	sig.S.FillBytes(compact[32:])
	return compact, nil
}
