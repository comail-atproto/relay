// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestPIIRecoveryAcrossStoreReopens(t *testing.T) {
	ctx := t.Context()
	key := testKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.sqlite")
	backup := filepath.Join(dir, "backup.sqlite")
	open := func(path string, key PIIKey, mode PIIMode) (*Store, error) {
		return openRelayDatabase(path, key, StoreOptions{PIIMode: mode})
	}
	s, err := open(path, key, PIIModeLegacy)
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:pii-recovery"
	id, secret, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{
		OwnerDID: did, URL: "https://recovery.example", PayloadMode: InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	rsa, ed := []byte{0x30, 'r', 's', 'a'}, []byte{0x30, 'e', 'd'}
	rsaCiphertext, err := EncryptBytes(key, rsa)
	if err != nil {
		t.Fatal(err)
	}
	edCiphertext, err := EncryptBytes(key, ed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO domain_mail_state(domain, member_did, dkim_rsa_privkey, dkim_ed_privkey)
		VALUES ('recovery.example', ?, ?, ?)`, did, rsaCiphertext, edCiphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, backup); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	rejectStrict := func(key PIIKey) {
		t.Helper()
		if strict, err := open(path, key, PIIModeStrict); err == nil {
			strict.Close()
			t.Fatal("strict startup accepted invalid private fields or key")
		}
	}
	rejectStrict(key)
	rejectStrict(nil)
	convert := func(path, target string) {
		t.Helper()
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for range 100 {
			p, err := ReencryptPIIBatch(ctx, db, key, target, 1, true)
			if err != nil {
				t.Fatalf("convert %s: %v", target, err)
			}
			if p.Remaining == 0 {
				return
			}
		}
		t.Fatal("conversion did not complete")
	}
	convert(path, "bound")
	rejectStrict(testKey(t))
	assertWebhook := func(s *Store) {
		t.Helper()
		endpoint, err := s.GetInboundWebhookEndpoint(ctx, id, did)
		if err != nil || endpoint == nil || endpoint.HMACSecret != secret {
			t.Fatalf("webhook secret changed: %v", err)
		}
	}
	s, err = open(path, key, PIIModeStrict)
	if err != nil {
		t.Fatal(err)
	}
	assertWebhook(s)
	var original string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=?`, id).Scan(&original); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"plaintext", strings.TrimPrefix(original, boundPIIPrefix)} {
		if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET hmac_secret=? WHERE id=?`, invalid, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetInboundWebhookEndpoint(ctx, id, did); err == nil {
			t.Fatal("strict live read accepted unbound data")
		}
		rejectStrict(key)
	}
	if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET hmac_secret=? WHERE id=?`, original, id); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	convert(backup, "bound")
	recovered, err := open(backup, key, PIIModeStrict)
	if err != nil {
		t.Fatal(err)
	}
	assertWebhook(recovered)
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}
	convert(path, "legacy")
	s, err = open(path, key, PIIModeLegacy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	assertWebhook(s)
	rescan := [][]byte{nil, nil}
	if err := s.db.QueryRow(`SELECT dkim_rsa_privkey, dkim_ed_privkey FROM domain_mail_state WHERE domain='recovery.example'`).Scan(&rescan[0], &rescan[1]); err != nil {
		t.Fatal(err)
	}
	for i, want := range [][]byte{rsa, ed} {
		got, err := DecryptBytes(key, rescan[i])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("legacy key recovery: %v", err)
		}
	}
}
