// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrivateFormatModesAndDowngradeRejection(t *testing.T) {
	key := testKey(t)
	bound := &Store{piiKey: key, piiMode: PIIModeBound}
	strict := &Store{piiKey: key, piiMode: PIIModeStrict}
	legacy := &Store{piiKey: key}
	encrypted, err := bound.encryptPrivateText("private@example.test", "members", "contact_email", "did:plc:one")
	if err != nil || !strings.HasPrefix(encrypted, boundPIIPrefix) {
		t.Fatalf("bound encryption: %v", err)
	}
	for _, s := range []*Store{bound, strict, legacy} {
		got, err := s.decryptPrivateText(encrypted, "members", "contact_email", "did:plc:one")
		if err != nil || got != "private@example.test" {
			t.Fatalf("mixed reader: %v", err)
		}
		if _, err = s.decryptPrivateText(encrypted, "members", "contact_email", "did:plc:other"); err == nil {
			t.Fatal("accepted another member's address")
		}
		if _, err = s.decryptPrivateText(encrypted, "members", "pending_email", "did:plc:one"); err == nil {
			t.Fatal("accepted address in another field")
		}
	}
	old, err := EncryptPII(key, "private@example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{old, "private@example.test", strings.TrimPrefix(encrypted, boundPIIPrefix), "ENC:ROW2:unknown"} {
		if _, err := strict.decryptPrivateText(value, "members", "contact_email", "did:plc:one"); err == nil {
			t.Fatal("strict reader accepted legacy, plaintext or unknown format")
		}
	}
	if got, err := strict.decryptPrivateText("", "members", "contact_email", "did:plc:one"); err != nil || got != "" {
		t.Fatalf("empty field: %v", err)
	}
	blob, err := bound.encryptPrivateDKIM([]byte("private key"), "one.example", "dkim_rsa_privkey")
	if err != nil || blob[0] != boundBytesMagic {
		t.Fatalf("bound key encryption: %v", err)
	}
	for _, s := range []*Store{bound, strict, legacy} {
		got, err := s.decryptPrivateDKIM(blob, "one.example", "dkim_rsa_privkey")
		if err != nil || !bytes.Equal(got, []byte("private key")) {
			t.Fatalf("bound key read: %v", err)
		}
		if _, err = s.decryptPrivateDKIM(blob, "other.example", "dkim_rsa_privkey"); err == nil {
			t.Fatal("accepted another domain's key")
		}
		if _, err = s.decryptPrivateDKIM(blob, "one.example", "dkim_ed_privkey"); err == nil {
			t.Fatal("accepted another key type")
		}
	}
	oldBlob, err := EncryptBytes(key, []byte("private key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{oldBlob, []byte("private key"), blob[1:]} {
		if _, err := strict.decryptPrivateDKIM(value, "one.example", "dkim_rsa_privkey"); err == nil {
			t.Fatal("strict reader accepted an unbound private key")
		}
	}
	if _, err := strict.decryptPrivateDKIM(nil, "one.example", "dkim_rsa_privkey"); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateFormatRejectsUnsafeConfiguration(t *testing.T) {
	for _, mode := range []PIIMode{PIIModeBound, PIIModeStrict, "unknown"} {
		if _, err := normalizePIIMode(mode, nil); err == nil {
			t.Fatalf("accepted %q without a valid key", mode)
		}
	}
	for _, mode := range []PIIMode{"", PIIModeLegacy, PIIModeBound, PIIModeStrict} {
		for _, size := range []int{16, 24, 31, 33} {
			if _, err := normalizePIIMode(mode, make(PIIKey, size)); err == nil {
				t.Fatalf("accepted %d-byte key in %q mode", size, mode)
			}
		}
	}
	if mode, err := normalizePIIMode("", nil); err != nil || mode != PIIModeLegacy {
		t.Fatal("default mode changed")
	}
}
