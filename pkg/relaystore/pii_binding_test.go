// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func TestDomainDKIMBoundReads(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:binding", "one.example")
	insertTestMemberWithDomain(t, s, "did:plc:binding2", "two.example")
	block, err := aes.NewCipher(s.piiKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	bound := append([]byte{0xfe}, nonce...)
	bound = gcm.Seal(bound, nonce, []byte("rsa private key"), []byte("member_domains\x00dkim_rsa_privkey\x00one.example"))
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_rsa_privkey = ? WHERE domain = ?`, bound, "one.example"); err != nil {
		t.Fatal(err)
	}
	d, err := s.GetMemberDomain(ctx, "one.example")
	if err != nil || string(d.DKIMRSAPriv) != "rsa private key" {
		t.Fatalf("bound read: domain=%v err=%v", d, err)
	}
	if _, err := s.RotateLegacyDKIMRows(ctx); err != nil {
		t.Fatal(err)
	}
	d, err = s.GetMemberDomain(ctx, "one.example")
	if err != nil || string(d.DKIMRSAPriv) != "rsa private key" {
		t.Fatalf("recovery changed bound key: domain=%v err=%v", d, err)
	}
	resetMigrationRecord(t, s, PIIAtRestEncrypt.Name)
	if err := s.RunDataMigration(ctx, PIIAtRestEncrypt); err != nil {
		t.Fatal(err)
	}
	d, err = s.GetMemberDomain(ctx, "one.example")
	if err != nil || string(d.DKIMRSAPriv) != "rsa private key" {
		t.Fatalf("migration changed bound key: domain=%v err=%v", d, err)
	}
	if _, err := s.ListMemberDomains(ctx, "did:plc:binding"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetMemberByDomain(ctx, "one.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptDomainDKIM(nil, bound, "one.example", "dkim_rsa_privkey"); err == nil {
		t.Fatal("bound ciphertext accepted without key")
	}
	if _, err := decryptDomainDKIM(testKey(t), bound, "one.example", "dkim_rsa_privkey"); err == nil {
		t.Fatal("bound ciphertext accepted with wrong key")
	}
	if _, err := decryptDomainDKIM(s.piiKey, []byte{boundBytesMagic}, "one.example", "dkim_rsa_privkey"); err == nil {
		t.Fatal("truncated bound ciphertext accepted")
	}
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_rsa_privkey = ? WHERE domain = ?`, bound, "two.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMemberDomain(ctx, "two.example"); err == nil {
		t.Fatal("moved ciphertext authenticated")
	}
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_ed_privkey = ? WHERE domain = ?`, bound, "one.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMemberDomain(ctx, "one.example"); err == nil {
		t.Fatal("ciphertext moved between columns authenticated")
	}
}
