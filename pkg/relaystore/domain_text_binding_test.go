// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"
)

func domainBoundTextFixture(t *testing.T, key PIIKey, domain, column, value string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	payload := gcm.Seal(nonce, nonce, []byte(value), []byte("member_domains\x00"+column+"\x00"+domain))
	return "ENC:ROW1:" + base64.StdEncoding.EncodeToString(payload)
}

func TestDomainTextBoundReads(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:domaintext", "one.example")
	insertTestMemberWithDomain(t, s, "did:plc:domaintext2", "two.example")
	contact := domainBoundTextFixture(t, s.piiKey, "one.example", "contact_email", "contact@example.net")
	forward := domainBoundTextFixture(t, s.piiKey, "one.example", "forward_to", "forward@example.net")
	if _, err := s.db.Exec(`UPDATE member_domains SET contact_email=?, forward_to=? WHERE domain=?`, contact, forward, "one.example"); err != nil {
		t.Fatal(err)
	}
	d, err := s.GetMemberDomain(ctx, "one.example")
	if err != nil || d.ContactEmail != "contact@example.net" || d.ForwardTo != "forward@example.net" {
		t.Fatalf("bound domain read: %v %v", d, err)
	}
	if _, err := s.ListMemberDomains(ctx, "did:plc:domaintext"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetMemberByDomain(ctx, "one.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE domain_inbound_modes SET effective_mode=? WHERE domain=?`, InboundModeForwardAll, "one.example"); err != nil {
		t.Fatal(err)
	}
	_, got, found, err := s.GetDomainInboundRouting(ctx, " ONE.EXAMPLE ")
	if err != nil || !found || got != "forward@example.net" {
		t.Fatalf("routing: got %q found %v err %v", got, found, err)
	}
	if _, err := s.RotateLegacyForwardToRows(ctx); err != nil {
		t.Fatal(err)
	}
	d, err = s.GetMemberDomain(ctx, "one.example")
	if err != nil || d.ForwardTo != "forward@example.net" || d.ContactEmail != "contact@example.net" {
		t.Fatalf("rotation changed bound text: %v %v", d, err)
	}
	if _, err := DecryptPII(s.piiKey, contact); err == nil {
		t.Fatal("generic reader accepted bound ciphertext")
	}
	if _, err := s.db.Exec(`UPDATE member_domains SET contact_email=? WHERE domain=?`, contact, "two.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMemberDomain(ctx, "two.example"); err == nil {
		t.Fatal("moved row authenticated")
	}
	if _, err := s.db.Exec(`UPDATE member_domains SET forward_to=? WHERE domain=?`, contact, "one.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMemberDomain(ctx, "one.example"); err == nil {
		t.Fatal("moved column authenticated")
	}
}

func TestDomainTextLegacyAndInvalidEnvelopes(t *testing.T) {
	key := testKey(t)
	legacy, err := EncryptPII(key, "legacy@example.net")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"legacy@example.net", legacy} {
		got, err := decryptBoundPII(key, value, "member_domains", "contact_email", "one.example")
		if err != nil || got != "legacy@example.net" {
			t.Fatalf("legacy read %q: %q %v", value, got, err)
		}
	}
	bound := domainBoundTextFixture(t, key, "one.example", "contact_email", "value")
	for _, tc := range []struct {
		key   PIIKey
		value string
	}{
		{nil, bound}, {testKey(t), bound}, {key, "ENC:ROW1:"}, {key, "ENC:ROW1:!"},
	} {
		if _, err := decryptBoundPII(tc.key, tc.value, "member_domains", "contact_email", "one.example"); err == nil {
			t.Fatalf("accepted invalid envelope %q", tc.value)
		}
	}
}
