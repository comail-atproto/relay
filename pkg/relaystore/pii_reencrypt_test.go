// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

func TestPIIReencryptBatchRoundTrip(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:piimigrate','https://example.test','private@example.test','')`); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	p, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 1, false)
	if err != nil || p.Selected != 1 || p.Updated != 0 {
		t.Fatalf("preview: %+v %v", p, err)
	}
	var after string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&after); err != nil || before != after {
		t.Fatal("preview modified data")
	}
	for i := 0; i < 10; i++ {
		p, err = ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 1, true)
		if err != nil {
			t.Fatal(err)
		}
		if p.Remaining == 0 {
			break
		}
	}
	if p.Remaining != 0 {
		t.Fatal("migration did not finish")
	}
	if err = VerifyBoundPII(ctx, s.db, s.piiKey); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&after); err != nil || !strings.HasPrefix(after, boundPIIPrefix) {
		t.Fatal("webhook secret not bound")
	}
	for i := 0; i < 10; i++ {
		p, err = ReencryptPIIBatch(ctx, s.db, s.piiKey, "legacy", 1, true)
		if err != nil {
			t.Fatal(err)
		}
		if p.Remaining == 0 {
			break
		}
	}
	if err = s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&after); err != nil || strings.HasPrefix(after, boundPIIPrefix) {
		t.Fatal("rollback failed")
	}
	got, err := DecryptPII(s.piiKey, after)
	if err != nil || got != before {
		t.Fatal("rollback did not preserve value")
	}
}

func TestPIIReencryptDKIMRotationKeysForStrictMode(t *testing.T) {
	for _, state := range []string{DKIMRotationStateStaged, DKIMRotationStateActive} {
		t.Run(state, func(t *testing.T) {
			s := preparedTestStore(t, testKey(t))
			const did, domain = "did:plc:owner", "rotate.example"
			ctx := t.Context()
			insertTestMemberWithDomain(t, s, did, domain)
			stageRotationForTest(t, s, did, domain, "sel2")
			if state == DKIMRotationStateActive {
				if err := s.ActivateDKIMRotation(ctx, did, domain, rotationKeys("sel2")); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 1, true); err != nil {
				t.Fatal(err)
			}
			if err := VerifyBoundPII(ctx, s.db, s.piiKey); err != nil {
				t.Fatal(err)
			}
			s.piiMode = PIIModeStrict
			if state == DKIMRotationStateStaged {
				if err := s.ActivateDKIMRotation(ctx, did, domain, rotationKeys("sel2")); err != nil {
					t.Fatalf("activate after conversion: %v", err)
				}
			}
			if err := s.RollbackDKIMRotation(ctx, did, domain); err != nil {
				t.Fatalf("roll back after conversion: %v", err)
			}
		})
	}
}

func TestPIIReencryptRejectsCorruptAndMovedDataWithoutPartialWrites(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	bound, err := encryptBoundPII(s.piiKey, "private@example.test", "inbound_webhook_endpoints", "hmac_secret", "101")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at)
		VALUES (101,'did:plc:first','https://first.test','first-secret',''), (102,'did:plc:second','https://second.test',?,'')`, bound); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=101`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err == nil {
		t.Fatal("moved ciphertext accepted")
	} else {
		diagnostic := err.Error()
		for _, part := range []string{"inbound_webhook_endpoints", "hmac_secret", loghash.ForLog("102")} {
			if !strings.Contains(diagnostic, part) {
				t.Fatal("diagnostic omits safe location")
			}
		}
		for _, private := range []string{"did:plc:second", "first-secret", "private@example.test", bound} {
			if strings.Contains(diagnostic, private) {
				t.Fatal("diagnostic exposed private data")
			}
		}
	}
	var after string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=101`).Scan(&after); err != nil || before != after {
		t.Fatal("failed batch changed data")
	}
	if err := VerifyBoundPII(ctx, s.db, s.piiKey); err == nil {
		t.Fatal("strict scan accepted moved ciphertext")
	}
}

func TestPIIReencryptRejectsMalformedPrivateNotification(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO pending_notifications(kind,recipient,payload,created_at,next_attempt_at) VALUES ('accounts_message','accounts','{"sealed":"ENC:ROW2:unknown"}',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 5, false); err == nil {
		t.Fatal("unknown envelope accepted")
	}
}

func TestPIIReencryptAccountsNotificationAndRollback(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	msg := authorizedMessage(t, s, "did:plc:piinotification", 23)
	if err := s.QueueAccountsMessage(ctx, msg); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"bound", "legacy"} {
		p, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, target, 500, true)
		if err != nil || p.Remaining != 0 {
			t.Fatalf("migration %s: %+v %v", target, p, err)
		}
		rows, err := s.ClaimPendingNotifications(ctx, time.Now().Unix(), 10)
		if err != nil || len(rows) != 1 {
			t.Fatal("notification missing", err)
		}
		got, err := s.AccountsMessage(rows[0])
		if err != nil || got != msg {
			t.Fatal("notification changed", err)
		}
	}
}

func TestPIIReencryptWrongKeyRejectsWholeBatch(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	value, err := EncryptPII(s.piiKey, "private@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:keycheck','https://example.test',?,'')`, value); err != nil {
		t.Fatal(err)
	}
	wrong := make(PIIKey, 32)
	wrong[0] = 99
	if _, err = ReencryptPIIBatch(ctx, s.db, wrong, "bound", 500, true); err == nil {
		t.Fatal("wrong key accepted")
	}
	var after string
	if err = s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&after); err != nil || after != value {
		t.Fatal("failed batch changed data")
	}
}

func TestPIIReencryptEmptyStoreAndUnknownBlobMarker(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if err := VerifyBoundPII(ctx, s.db, s.piiKey); err != nil {
		t.Fatal("empty inventory rejected", err)
	}
	insertTestMemberWithDomain(t, s, "did:plc:badmarker", "badmarker.example")
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_rsa_privkey=? WHERE domain=?`, []byte{0xfd, 1, 2, 3}, "badmarker.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err == nil {
		t.Fatal("unknown blob marker accepted")
	}
}

func TestPIIReencryptPlainDERPreservesCAS(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:plainder", "plainder.example")
	raw := []byte{0x30, 0x02, 0x01, 0x00}
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_rsa_privkey=? WHERE domain=?`, raw, "plainder.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err != nil {
		t.Fatal(err)
	}
	var encrypted []byte
	if err := s.db.QueryRow(`SELECT dkim_rsa_privkey FROM domain_mail_state WHERE domain=?`, "plainder.example").Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	plain, err := decryptDomainDKIM(s.piiKey, encrypted, "plainder.example", "dkim_rsa_privkey")
	if err != nil || !bytes.Equal(plain, raw) || encrypted[0] != boundBytesMagic {
		t.Fatal("DER changed during migration")
	}
	if _, err = ReencryptPIIBatch(ctx, s.db, s.piiKey, "legacy", 500, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(`SELECT dkim_rsa_privkey FROM domain_mail_state WHERE domain=?`, "plainder.example").Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	plain, err = DecryptBytes(s.piiKey, encrypted)
	if err != nil || encrypted[0] != encBytesMagic || !bytes.Equal(plain, raw) {
		t.Fatal("legacy DER changed")
	}
}

func TestPIIReencryptInventoryKeepsMetadata(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	statements := []string{
		`INSERT INTO inbound_webhook_endpoints(id,owner_did,url,hmac_secret,static_headers,created_at) VALUES (31,'did:plc:inventory','https://example.test','seven','eight','preserve')`,
		`INSERT INTO webhook_endpoints(id,member_did,url,secret,created_at,updated_at) VALUES (32,'did:plc:inventory','https://example.test','nine','preserve','preserve')`,
	}
	for _, q := range statements {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() (string, string) {
		var metadata, indexes string
		err := s.db.QueryRow(`SELECT (SELECT created_at FROM inbound_webhook_endpoints WHERE id=31) || '|' || (SELECT updated_at FROM webhook_endpoints WHERE id=32)`).Scan(&metadata)
		if err != nil {
			t.Fatal(err)
		}
		err = s.db.QueryRow(`SELECT group_concat(name || ':' || coalesce(sql,''),'|') FROM (SELECT name,sql FROM sqlite_master WHERE type='index' ORDER BY name)`).Scan(&indexes)
		if err != nil {
			t.Fatal(err)
		}
		return metadata, indexes
	}
	metadata, indexes := snapshot()
	p, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true)
	if err != nil || p.Remaining != 0 {
		t.Fatalf("migration: %+v %v", p, err)
	}
	if err = VerifyBoundPII(ctx, s.db, s.piiKey); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ query, table, column, id, want string }{
		{`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=31`, "inbound_webhook_endpoints", "hmac_secret", "31", "seven"},
		{`SELECT static_headers FROM inbound_webhook_endpoints WHERE id=31`, "inbound_webhook_endpoints", "static_headers", "31", "eight"},
		{`SELECT secret FROM webhook_endpoints WHERE id=32`, "webhook_endpoints", "secret", "32", "nine"},
	}
	for _, tc := range tests {
		var ciphertext string
		if err := s.db.QueryRow(tc.query).Scan(&ciphertext); err != nil {
			t.Fatal(err)
		}
		got, err := decryptBoundPII(s.piiKey, ciphertext, tc.table, tc.column, tc.id)
		if err != nil || got != tc.want || !strings.HasPrefix(ciphertext, boundPIIPrefix) {
			t.Fatalf("inventory %s.%s failed", tc.table, tc.column)
		}
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "legacy", 500, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		var ciphertext string
		if err := s.db.QueryRow(tc.query).Scan(&ciphertext); err != nil {
			t.Fatal(err)
		}
		got, err := DecryptPII(s.piiKey, ciphertext)
		if err != nil || got != tc.want || !strings.HasPrefix(ciphertext, piiPrefix) || strings.HasPrefix(ciphertext, boundPIIPrefix) {
			t.Fatalf("legacy inventory %s.%s failed", tc.table, tc.column)
		}
	}
	afterMetadata, afterIndexes := snapshot()
	if metadata != afterMetadata || indexes != afterIndexes {
		t.Fatal("metadata or indexes changed")
	}
}

func TestPIIReencryptEmptyBlobsWithChangedText(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	insertTestMemberWithDomain(t, s, "did:plc:emptyblob", "emptyblob.example")
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:emptyblob','https://example.test','private','');
		UPDATE domain_mail_state SET dkim_rsa_privkey=x'', dkim_ed_privkey=x'' WHERE domain='emptyblob.example'`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err != nil {
		t.Fatal(err)
	}
	var rsaType, edType string
	var rsaLen, edLen int
	if err := s.db.QueryRow(`SELECT typeof(dkim_rsa_privkey), length(dkim_rsa_privkey), typeof(dkim_ed_privkey), length(dkim_ed_privkey) FROM domain_mail_state WHERE domain='emptyblob.example'`).Scan(&rsaType, &rsaLen, &edType, &edLen); err != nil || rsaType != "blob" || edType != "blob" || rsaLen != 0 || edLen != 0 {
		t.Fatal("empty BLOBs changed", err)
	}
}

func TestPIIReencryptWriteFailureRollsBackEarlierRows(t *testing.T) {
	s := preparedTestStore(t, testKey(t))
	ctx := context.Background()
	if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:rollback1','https://one.test','private',''), (2,'did:plc:rollback2','https://two.test','private','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER fail_second_pii BEFORE UPDATE OF hmac_secret ON inbound_webhook_endpoints WHEN OLD.id=2 BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, "bound", 500, true); err == nil {
		t.Fatal("write failure ignored")
	}
	var got string
	if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&got); err != nil || got != "private" {
		t.Fatal("first row was not rolled back")
	}
}

func TestPIIReencryptRequiresCompletedCurrentSchema(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *Store)
	}{
		{"older", func(t *testing.T, s *Store) {
			if _, err := s.db.Exec(`DELETE FROM schema_version WHERE version >= ?`, CurrentSchemaVersion); err != nil {
				t.Fatal(err)
			}
		}},
		{"incomplete marker", func(t *testing.T, s *Store) {
			if _, err := s.db.Exec(`UPDATE schema_version SET binary_marker='' WHERE version=?`, CurrentSchemaVersion); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing ledger", func(t *testing.T, s *Store) {
			if _, err := s.db.Exec(`DELETE FROM data_migrations WHERE name=?`, registeredDataMigrations[0].Name); err != nil {
				t.Fatal(err)
			}
		}},
		{"newer", func(t *testing.T, s *Store) {
			if _, err := s.db.Exec(`UPDATE schema_version SET version=? WHERE version=?`, maximumSupportedSchemaVersion+1, CurrentSchemaVersion); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := preparedTestStore(t, testKey(t))
			ctx := context.Background()
			if _, err := s.db.Exec(`INSERT INTO inbound_webhook_endpoints (id, owner_did, url, hmac_secret, created_at) VALUES (1,'did:plc:schema','https://example.test','private','')`); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, s)
			for _, target := range []string{"bound", "legacy"} {
				if _, err := ReencryptPIIBatch(ctx, s.db, s.piiKey, target, 500, true); err == nil {
					t.Fatalf("%s accepted", target)
				}
				var got string
				if err := s.db.QueryRow(`SELECT hmac_secret FROM inbound_webhook_endpoints WHERE id=1`).Scan(&got); err != nil || got != "private" {
					t.Fatal("rejected schema modified data")
				}
			}
			if err := VerifyBoundPII(ctx, s.db, s.piiKey); err == nil {
				t.Fatal("strict verification accepted schema")
			}
		})
	}
}
