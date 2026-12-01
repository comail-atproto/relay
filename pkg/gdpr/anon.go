// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoSalt means GDPR_ANON_SALT is empty after trimming whitespace.
var ErrNoSalt = errors.New("gdpr: GDPR_ANON_SALT env var unset")

// AnonPrefix marks stored anonymized identifiers. Changing it requires a data
// migration so existing rows remain recognizable.
const AnonPrefix = "anon:"

// RequireSalt reads the trimmed salt and rejects values shorter than 32 bytes.
// Callers requiring that minimum must validate before invoking the hash helpers.
func RequireSalt() (string, error) {
	salt := strings.TrimSpace(os.Getenv("GDPR_ANON_SALT"))
	if salt == "" {
		return "", ErrNoSalt
	}
	if len(salt) < 32 {
		return "", fmt.Errorf("gdpr: GDPR_ANON_SALT must be >= 32 chars (got %d)", len(salt))
	}
	return salt, nil
}

// AnonymizeDID returns anon: plus the first eight bytes of a salted SHA-256 hash.
// An unchanged salt and DID reproduce the same identifier across deletion.
// It panics on an empty salt.
func AnonymizeDID(did string) string {
	salt := mustSalt()
	sum := sha256.Sum256([]byte(salt + "|did|" + did))
	return AnonPrefix + hex.EncodeToString(sum[:8])
}

// AnonymizeRecipient hashes the salt, DID, and exact recipient string. DID
// scoping separates members' histories while unchanged inputs reproduce the
// same identifier. It panics on an empty salt.
func AnonymizeRecipient(did, recipient string) string {
	salt := mustSalt()
	sum := sha256.Sum256([]byte(salt + "|recipient|" + did + "|" + recipient))
	return AnonPrefix + hex.EncodeToString(sum[:8])
}

// IsAnonymized checks only the anon: prefix so callers can avoid rehashing
// already-anonymized values.
func IsAnonymized(v string) bool {
	return strings.HasPrefix(v, AnonPrefix)
}

// mustSalt panics on an empty trimmed salt instead of emitting an unsalted hash.
// It does not enforce RequireSalt's minimum length.
func mustSalt() string {
	salt := strings.TrimSpace(os.Getenv("GDPR_ANON_SALT"))
	if salt == "" {
		panic("gdpr: GDPR_ANON_SALT unset — fail closed rather than emit unsalted hashes")
	}
	return salt
}
