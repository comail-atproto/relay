// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// seedPlaintextMemberDomain bypasses encryption to reproduce legacy domain storage.
func seedPlaintextMemberDomain(t *testing.T, s *Store, domain, did, email, forwardTo string, rsaPriv, edPriv []byte) {
	t.Helper()
	_, err := s.db.Exec(
		`INSERT INTO member_domains
		    (domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, forward_to, contact_email, created_at, warmup_eligible)
		 VALUES (?, ?, ?, x'', x'', ?, ?, ?, ?, 0)`,
		domain, did, []byte("hash-placeholder"),
		"selector-1",
		forwardTo, email, formatTime(time.Now().UTC()),
	)
	if err != nil {
		t.Fatalf("seed member_domains: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO domain_mail_state (domain, member_did, dkim_rsa_privkey, dkim_ed_privkey)
		VALUES (?, ?, ?, ?)`, domain, did, rsaPriv, edPriv); err != nil {
		t.Fatal(err)
	}
}

// seedPlaintextMember bypasses encryption to reproduce legacy member storage.
func seedPlaintextMember(t *testing.T, s *Store, did, email string) {
	t.Helper()
	now := formatTime(time.Now().UTC())
	_, err := s.db.Exec(
		`INSERT INTO members
		    (did, status, suspend_reason, send_count, hourly_limit, daily_limit, did_verified, terms_accepted_at, terms_version, plan, created_at, updated_at, contact_email)
		 VALUES (?, ?, ?, 0, 100, 1000, 1, ?, 'v1', 'self-host', ?, ?, ?)`,
		did, "active", "", now, now, now, email,
	)
	if err != nil {
		t.Fatalf("seed members: %v", err)
	}
}

func TestPIIAtRestEncrypt_RewritesPlaintextRows(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:pii-test"
	const domain = "pii.example"
	const email = "verified@example.com"
	const forward = "fwd@example.com"
	rsa := []byte{0x30, 0x82, 0x01, 0x02, 0xDE, 0xAD, 0xBE, 0xEF}
	ed := []byte{0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05}

	seedPlaintextMember(t, s, did, email)
	seedPlaintextMemberDomain(t, s, domain, did, email, forward, rsa, ed)
	resetMigrationRecord(t, s, PIIAtRestEncrypt.Name)

	if err := s.RunDataMigration(ctx, PIIAtRestEncrypt); err != nil {
		t.Fatalf("run migration: %v", err)
	}

	// Relay encrypts the signing keys it owns and leaves Accounts data intact.
	var membersEmail string
	if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did = ?`, did).Scan(&membersEmail); err != nil {
		t.Fatalf("read members.contact_email: %v", err)
	}
	if membersEmail != email {
		t.Errorf("members.contact_email mutated by PII migration: got %q, want plaintext %q", membersEmail, email)
	}
	if strings.HasPrefix(membersEmail, piiPrefix) {
		t.Errorf("members.contact_email gained %q prefix — regression: %q", piiPrefix, membersEmail)
	}

	var dEmail, dForward string
	var dRSA, dEd []byte
	if err := s.db.QueryRow(
		`SELECT contact_email, forward_to, ds.dkim_rsa_privkey, ds.dkim_ed_privkey
		 FROM member_domains d JOIN domain_mail_state ds USING (domain) WHERE domain = ?`,
		domain,
	).Scan(&dEmail, &dForward, &dRSA, &dEd); err != nil {
		t.Fatalf("read member_domains: %v", err)
	}
	if dEmail != email || dForward != forward {
		t.Errorf("migration changed account domain addresses: %q, %q", dEmail, dForward)
	}
	if len(dRSA) == 0 || dRSA[0] != encBytesMagic {
		t.Errorf("dkim_rsa_privkey missing 0xFF magic: % x", dRSA)
	}
	if len(dEd) == 0 || dEd[0] != encBytesMagic {
		t.Errorf("dkim_ed_privkey missing 0xFF magic: % x", dEd)
	}

	gotRSA, err := DecryptBytes(s.piiKey, dRSA)
	if err != nil {
		t.Fatalf("decrypt rsa: %v", err)
	}
	if string(gotRSA) != string(rsa) {
		t.Errorf("decrypted rsa mismatch: % x vs % x", gotRSA, rsa)
	}
	gotEd, err := DecryptBytes(s.piiKey, dEd)
	if err != nil {
		t.Fatalf("decrypt ed: %v", err)
	}
	if string(gotEd) != string(ed) {
		t.Errorf("decrypted ed mismatch: % x vs % x", gotEd, ed)
	}

	if err := s.RunDataMigration(ctx, PIIAtRestEncrypt); err != nil {
		t.Fatalf("second run: %v", err)
	}
}

func TestPIIAtRestEncrypt_NoPIIKeyIsNoOp(t *testing.T) {
	s := testStore(t) // no piiKey
	ctx := context.Background()

	const did, domain = "did:plc:nopii", "nopii.example"
	rsa := []byte{0x30, 0x82, 0x01}
	seedPlaintextMember(t, s, did, "")
	seedPlaintextMemberDomain(t, s, domain, did, "", "", rsa, []byte{0x30, 0x2E})
	resetMigrationRecord(t, s, PIIAtRestEncrypt.Name)

	if err := s.RunDataMigration(ctx, PIIAtRestEncrypt); err != nil {
		t.Fatalf("run migration: %v", err)
	}

	var got []byte
	if err := s.db.QueryRow(`SELECT dkim_rsa_privkey FROM domain_mail_state WHERE domain = ?`, domain).Scan(&got); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if !bytes.Equal(got, rsa) {
		t.Errorf("plaintext key changed: %x", got)
	}
}

func TestPIIAtRestEncrypt_SkipsAlreadyEncryptedRows(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const didLegacy = "did:plc:pii-legacy"
	seedPlaintextMember(t, s, didLegacy, "legacy@example.com")
	seedPlaintextMemberDomain(t, s, "legacy.example", didLegacy,
		"legacy@example.com", "legacy-fwd@example.com",
		[]byte{0x30, 0x82, 0xCA, 0xFE}, []byte{0x30, 0x2E, 0xC0, 0xFE},
	)

	// Seed the parent member for the foreign key, then write an encrypted domain.
	seedPlaintextMember(t, s, "did:plc:pii-encrypted", "irrelevant@example.com")
	now := time.Now().UTC()
	if err := s.InsertMemberDomain(ctx, &MemberDomain{
		Domain:       "encrypted.example",
		DID:          "did:plc:pii-encrypted",
		APIKeyHash:   []byte("hash-placeholder"),
		DKIMRSAPriv:  []byte{0x30, 0x82, 0xDE, 0xAD},
		DKIMEdPriv:   []byte{0x30, 0x2E, 0xBE, 0xEF},
		DKIMSelector: "selector-2",
		ForwardTo:    "encfwd@example.com",
		ContactEmail: "enc@example.com",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	var emailBefore, forwardBefore string
	var rsaBefore, edBefore []byte
	if err := s.db.QueryRow(
		`SELECT contact_email, forward_to, ds.dkim_rsa_privkey, ds.dkim_ed_privkey
		 FROM member_domains d JOIN domain_mail_state ds USING (domain) WHERE domain = ?`,
		"encrypted.example",
	).Scan(&emailBefore, &forwardBefore, &rsaBefore, &edBefore); err != nil {
		t.Fatalf("snapshot row B: %v", err)
	}

	resetMigrationRecord(t, s, PIIAtRestEncrypt.Name)
	if err := s.RunDataMigration(ctx, PIIAtRestEncrypt); err != nil {
		t.Fatalf("run migration: %v", err)
	}

	var legacyMemberAfter string
	if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did = ?`, didLegacy).Scan(&legacyMemberAfter); err != nil {
		t.Fatalf("read legacy member after: %v", err)
	}
	if strings.HasPrefix(legacyMemberAfter, piiPrefix) {
		t.Errorf("members.contact_email wrongly encrypted: %q", legacyMemberAfter)
	}
	var legacyDomainAfter string
	if err := s.db.QueryRow(`SELECT contact_email FROM member_domains WHERE domain = ?`, "legacy.example").Scan(&legacyDomainAfter); err != nil {
		t.Fatalf("read legacy domain after: %v", err)
	}
	if legacyDomainAfter != "legacy@example.com" {
		t.Errorf("migration changed Accounts domain address: %q", legacyDomainAfter)
	}

	// Re-encryption would change the nonce, so compare ciphertext byte for byte.
	var emailAfter, forwardAfter string
	var rsaAfter, edAfter []byte
	if err := s.db.QueryRow(
		`SELECT contact_email, forward_to, ds.dkim_rsa_privkey, ds.dkim_ed_privkey
		 FROM member_domains d JOIN domain_mail_state ds USING (domain) WHERE domain = ?`,
		"encrypted.example",
	).Scan(&emailAfter, &forwardAfter, &rsaAfter, &edAfter); err != nil {
		t.Fatalf("read row B after: %v", err)
	}
	if emailAfter != emailBefore {
		t.Errorf("already-encrypted contact_email mutated by migration")
	}
	if forwardAfter != forwardBefore {
		t.Errorf("already-encrypted forward_to mutated by migration")
	}
	if string(rsaAfter) != string(rsaBefore) {
		t.Errorf("already-encrypted dkim_rsa mutated by migration")
	}
	if string(edAfter) != string(edBefore) {
		t.Errorf("already-encrypted dkim_ed mutated by migration")
	}
}
