// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"crypto/rand"
	"testing"
)

func testKey(t *testing.T) PIIKey {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return PIIKey(key)
}

func TestEncryptDecryptPII_Roundtrip(t *testing.T) {
	key := testKey(t)
	plaintext := "user@example.com"

	encrypted, err := EncryptPII(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == plaintext {
		t.Fatal("encrypted should differ from plaintext")
	}
	if encrypted[:4] != "ENC:" {
		t.Fatalf("expected ENC: prefix, got %q", encrypted[:10])
	}

	decrypted, err := DecryptPII(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted != plaintext {
		t.Fatalf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptPII_EmptyValuePassthrough(t *testing.T) {
	key := testKey(t)
	result, err := EncryptPII(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if result != "" {
		t.Fatalf("empty value should pass through, got %q", result)
	}
}

func TestEncryptPII_NilKeyPassthrough(t *testing.T) {
	result, err := EncryptPII(nil, "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result != "user@example.com" {
		t.Fatalf("nil key should pass through, got %q", result)
	}
}

func TestDecryptPII_PlaintextPassthrough(t *testing.T) {
	key := testKey(t)
	result, err := DecryptPII(key, "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result != "user@example.com" {
		t.Fatalf("plaintext should pass through, got %q", result)
	}
}

func TestDecryptPII_NilKeyWithEncryptedValue(t *testing.T) {
	_, err := DecryptPII(nil, "ENC:somedata")
	if err == nil {
		t.Fatal("expected error when decrypting with nil key")
	}
}

func TestEncryptPII_DifferentNonceEachTime(t *testing.T) {
	key := testKey(t)
	a, _ := EncryptPII(key, "same@email.com")
	b, _ := EncryptPII(key, "same@email.com")
	if a == b {
		t.Fatal("same plaintext should produce different ciphertext (random nonce)")
	}
}

func TestDecryptPII_WrongKey(t *testing.T) {
	key1 := testKey(t)
	key2 := testKey(t)

	encrypted, _ := EncryptPII(key1, "secret@email.com")
	_, err := DecryptPII(key2, encrypted)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key")
	}
}

func TestEncryptDecryptBytes_Roundtrip(t *testing.T) {
	key := testKey(t)
	// Use a realistic PKCS8 prefix so the magic-byte vs. DER distinction is exercised.
	plaintext := append([]byte{0x30, 0x82, 0x04, 0xa4}, []byte("fake-pkcs8-blob-rest-of-bytes")...)

	enc, err := EncryptBytes(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) == 0 || enc[0] != encBytesMagic {
		t.Fatalf("encrypted output must start with magic byte; got %x", enc[:min(4, len(enc))])
	}
	dec, err := DecryptBytes(key, enc)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != string(plaintext) {
		t.Errorf("roundtrip mismatch: got %q, want %q", dec, plaintext)
	}
}

// Legacy PKCS8 rows must remain readable without re-encryption.
func TestDecryptBytes_LegacyPKCS8Passthrough(t *testing.T) {
	key := testKey(t)
	// PKCS8 DER always begins with the SEQUENCE tag 0x30.
	legacy := append([]byte{0x30, 0x82, 0x04, 0xa4}, make([]byte, 100)...)

	out, err := DecryptBytes(key, legacy)
	if err != nil {
		t.Fatalf("legacy PKCS8 must pass through, got error: %v", err)
	}
	if string(out) != string(legacy) {
		t.Error("legacy PKCS8 must round-trip unchanged through DecryptBytes")
	}
}

func TestEncryptBytes_NilKeyPassthrough(t *testing.T) {
	plaintext := []byte{0x30, 0x82, 0x04, 0xa4, 'p', 'k', 'c', 's', '8'}
	out, err := EncryptBytes(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(plaintext) {
		t.Errorf("nil key: got %q, want %q", out, plaintext)
	}
}

func TestEncryptBytes_EmptyValuePassthrough(t *testing.T) {
	key := testKey(t)
	out, err := EncryptBytes(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Errorf("empty input: got %x, want empty", out)
	}
}

// Missing keys must fail before handing ciphertext to the PKCS8 parser.
func TestDecryptBytes_EncryptedRowWithNoKeyErrors(t *testing.T) {
	key := testKey(t)
	enc, err := EncryptBytes(key, []byte{0x30, 0x82, 0x01, 0x00, 'p', 'k'})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptBytes(nil, enc); err == nil {
		t.Fatal("expected error when decrypting encrypted blob with nil key, got nil")
	}
}

func TestEncryptBytes_DifferentNonceEachTime(t *testing.T) {
	key := testKey(t)
	pt := []byte{0x30, 0x82, 'x', 'y', 'z'}
	a, _ := EncryptBytes(key, pt)
	b, _ := EncryptBytes(key, pt)
	if string(a) == string(b) {
		t.Error("two encryptions of same plaintext produced identical output — nonce reuse")
	}
}

func TestDecryptBytes_WrongKeyFails(t *testing.T) {
	k1 := testKey(t)
	k2 := testKey(t)
	enc, _ := EncryptBytes(k1, []byte{0x30, 'd', 'k', 'i', 'm'})
	if _, err := DecryptBytes(k2, enc); err == nil {
		t.Fatal("DecryptBytes must fail with wrong key")
	}
}
