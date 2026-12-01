// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

const piiPrefix = "ENC:"
const boundPIIPrefix = "ENC:ROW1:"

// PIIKey is a 32-byte AES-256 key for private store fields. An empty key
// allows plaintext writes and legacy plaintext reads; encrypted reads
// require the key.
type PIIKey []byte

// EncryptPII returns ENC: followed by base64(nonce + ciphertext + tag)
// using AES-256-GCM. An empty key or value passes through unchanged.
func EncryptPII(key PIIKey, value string) (string, error) {
	if len(key) == 0 || value == "" {
		return value, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("pii: new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("pii: rand nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(value), nil)
	return piiPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// encBytesMagic distinguishes encrypted blobs from legacy DER keys.
// PKCS8, PKCS1 and X.509 DER start with the SEQUENCE tag 0x30, not 0xFF.
const encBytesMagic = 0xFF

// Bound blobs use a distinct marker so legacy ciphertext nonces stay unambiguous.
const boundBytesMagic = 0xFE

// EncryptBytes returns a magic byte, nonce and AES-256-GCM ciphertext.
// It preserves the BLOB type used for RSA and Ed25519 PKCS8 keys. An
// empty key or value passes through unchanged; legacy plaintext keys
// remain readable and encrypt on their next write.
func EncryptBytes(key PIIKey, value []byte) ([]byte, error) {
	if len(key) == 0 || len(value) == 0 {
		return value, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pii: new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("pii: rand nonce: %w", err)
	}
	out := make([]byte, 0, 1+gcm.NonceSize()+len(value)+gcm.Overhead())
	out = append(out, encBytesMagic)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, value, nil)
	return out, nil
}

// DecryptBytes passes empty or unmarked legacy values through unchanged.
// Marked ciphertext requires a key and must authenticate successfully.
func DecryptBytes(key PIIKey, value []byte) ([]byte, error) {
	if len(value) == 0 {
		return value, nil
	}
	if value[0] != encBytesMagic {
		return value, nil
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("pii: encrypted blob but no key configured")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pii: new gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	// value layout: [magic byte | nonce | ciphertext+tag]
	if len(value) < 1+nonceSize {
		return nil, fmt.Errorf("pii: encrypted blob too short")
	}
	nonce := value[1 : 1+nonceSize]
	ct := value[1+nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("pii: decrypt: %w", err)
	}
	return plaintext, nil
}

// DecryptPII passes values without the ENC: prefix through unchanged.
// Prefixed ciphertext requires a key and must authenticate successfully.
func DecryptPII(key PIIKey, value string) (string, error) {
	if !strings.HasPrefix(value, piiPrefix) {
		return value, nil
	}
	if len(key) == 0 {
		return "", fmt.Errorf("pii: encrypted value but no key configured")
	}
	raw, err := base64.StdEncoding.DecodeString(value[len(piiPrefix):])
	if err != nil {
		return "", fmt.Errorf("pii: base64 decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("pii: new gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", fmt.Errorf("pii: ciphertext too short")
	}
	plaintext, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return "", fmt.Errorf("pii: decrypt: %w", err)
	}
	return string(plaintext), nil
}

// decryptDomainDKIM accepts legacy blobs and row-bound DKIM envelopes. A bound
// envelope is 0xFE, nonce, and GCM ciphertext/tag; its AAD is the NUL-separated
// table, column, and domain. Store mode controls legacy acceptance.
func decryptDomainDKIM(key PIIKey, value []byte, domain, column string) ([]byte, error) {
	if len(value) == 0 || value[0] != boundBytesMagic {
		return DecryptBytes(key, value)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("pii: encrypted blob but no key configured")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("pii: new gcm: %w", err)
	}
	if len(value) < 1+gcm.NonceSize() {
		return nil, fmt.Errorf("pii: encrypted blob too short")
	}
	nonce := value[1 : 1+gcm.NonceSize()]
	aad := []byte("member_domains\x00" + column + "\x00" + domain)
	plaintext, err := gcm.Open(nil, nonce, value[1+gcm.NonceSize():], aad)
	if err != nil {
		return nil, fmt.Errorf("pii: decrypt: %w", err)
	}
	return plaintext, nil
}

// decryptBoundPII accepts plaintext and legacy ciphertext as well as row-bound
// text. ROW1 contains base64(nonce + GCM ciphertext/tag); its AAD is the
// NUL-separated table, column, and row key. Store mode controls legacy acceptance.
func decryptBoundPII(key PIIKey, value, table, column, row string) (string, error) {
	if !strings.HasPrefix(value, boundPIIPrefix) {
		return DecryptPII(key, value)
	}
	if len(key) == 0 {
		return "", fmt.Errorf("pii: encrypted value but no key configured")
	}
	raw, err := base64.StdEncoding.DecodeString(value[len(boundPIIPrefix):])
	if err != nil {
		return "", fmt.Errorf("pii: base64 decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("pii: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("pii: new gcm: %w", err)
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("pii: ciphertext too short")
	}
	aad := []byte(table + "\x00" + column + "\x00" + row)
	plaintext, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
	if err != nil {
		return "", fmt.Errorf("pii: decrypt: %w", err)
	}
	return string(plaintext), nil
}

// memberEmailForCopy rebinds ciphertext when a value moves between columns.
func (s *Store) memberEmailForCopy(value, did, source, destination string) (string, error) {
	if s.piiMode == PIIModeLegacy && !strings.HasPrefix(value, boundPIIPrefix) {
		return value, nil
	}
	plain, err := s.decryptPrivateText(value, "members", source, did)
	if err != nil {
		return "", err
	}
	return s.encryptPrivateText(plain, "members", destination, did)
}
