// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
)

func TestGenerateAPIKey(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}

	if len(key) < 20 {
		t.Errorf("API key too short: %d chars", len(key))
	}

	// Should have the prefix
	if key[:6] != "atmos_" {
		t.Errorf("API key prefix = %q, want %q", key[:6], "atmos_")
	}

	// Two keys should be different
	key2, _ := GenerateAPIKey()
	if key == key2 {
		t.Error("two generated keys are identical")
	}
}

func TestHashAndVerifyAPIKey(t *testing.T) {
	key, _ := GenerateAPIKey()

	hash, err := HashAPIKey(key)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}

	if len(hash) == 0 {
		t.Fatal("hash is empty")
	}

	// Valid key should verify
	if !VerifyAPIKey(key, hash) {
		t.Error("VerifyAPIKey returned false for correct key")
	}

	// Wrong key should not verify
	if VerifyAPIKey("atmos_wrongkey", hash) {
		t.Error("VerifyAPIKey returned true for wrong key")
	}

	// Empty key should not verify
	if VerifyAPIKey("", hash) {
		t.Error("VerifyAPIKey returned true for empty key")
	}
}
