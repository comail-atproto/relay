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

// PIIMode controls the private-field rollout without changing the encryption key.
type PIIMode string

const (
	PIIModeLegacy PIIMode = "legacy"
	PIIModeBound  PIIMode = "bound"
	PIIModeStrict PIIMode = "strict"
)

func normalizePIIMode(mode PIIMode, key PIIKey) (PIIMode, error) {
	if len(key) != 0 && len(key) != 32 {
		return "", fmt.Errorf("private-field encryption requires a 32-byte PII key")
	}
	if mode == "" {
		mode = PIIModeLegacy
	}
	switch mode {
	case PIIModeLegacy:
		return mode, nil
	case PIIModeBound, PIIModeStrict:
		if len(key) != 32 {
			return "", fmt.Errorf("bound private-field mode requires a 32-byte PII key")
		}
		return mode, nil
	default:
		return "", fmt.Errorf("RELAY_PII_MODE must be legacy, bound or strict")
	}
}

func sealPrivateValue(key PIIKey, value []byte, table, column, row string) ([]byte, error) {
	if len(key) != 32 || table == "" || column == "" || row == "" {
		return nil, fmt.Errorf("private-field encryption requires a key and row identity")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("private-field cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("private-field cipher: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("private-field nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, value, []byte(table+"\x00"+column+"\x00"+row)), nil
}

func encryptBoundPII(key PIIKey, value, table, column, row string) (string, error) {
	if value == "" {
		return "", nil
	}
	sealed, err := sealPrivateValue(key, []byte(value), table, column, row)
	if err != nil {
		return "", err
	}
	return boundPIIPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func encryptBoundDKIM(key PIIKey, value []byte, domain, column string) ([]byte, error) {
	if len(value) == 0 {
		return value, nil
	}
	sealed, err := sealPrivateValue(key, value, "member_domains", column, domain)
	if err != nil {
		return nil, err
	}
	return append([]byte{boundBytesMagic}, sealed...), nil
}

func (s *Store) encryptPrivateText(value, table, column, row string) (string, error) {
	if s.piiMode == PIIModeBound || s.piiMode == PIIModeStrict {
		return encryptBoundPII(s.piiKey, value, table, column, row)
	}
	return EncryptPII(s.piiKey, value)
}

func (s *Store) decryptPrivateText(value, table, column, row string) (string, error) {
	if s.piiMode == PIIModeStrict && value != "" && !strings.HasPrefix(value, boundPIIPrefix) {
		return "", fmt.Errorf("private-field read rejected an unbound value")
	}
	return decryptBoundPII(s.piiKey, value, table, column, row)
}

// DKIM keeps its original member_domains envelope binding after the storage move.
func (s *Store) encryptPrivateDKIM(value []byte, domain, column string) ([]byte, error) {
	if s.piiMode == PIIModeBound || s.piiMode == PIIModeStrict {
		return encryptBoundDKIM(s.piiKey, value, domain, column)
	}
	return EncryptBytes(s.piiKey, value)
}

func (s *Store) decryptPrivateDKIM(value []byte, domain, column string) ([]byte, error) {
	if s.piiMode == PIIModeStrict && len(value) > 0 && value[0] != boundBytesMagic {
		return nil, fmt.Errorf("private-field read rejected an unbound key")
	}
	return decryptDomainDKIM(s.piiKey, value, domain, column)
}
