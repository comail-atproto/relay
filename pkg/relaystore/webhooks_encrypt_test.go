// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Check stored ciphertext separately from accessor return values so missing
// encryption or decryption cannot hide behind a successful round trip.

import (
	"context"
	"strings"
	"testing"
)

// rawWebhookSecret reads storage directly, bypassing accessor decryption.
func rawWebhookSecret(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var secret string
	if err := s.db.QueryRow(`SELECT secret FROM webhook_endpoints WHERE id = ?`, id).Scan(&secret); err != nil {
		t.Fatalf("raw secret scan id=%d: %v", id, err)
	}
	return secret
}

func TestCreateWebhookEndpoint_EncryptsSecretAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const plaintext = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	e := &WebhookEndpoint{
		MemberDID:   "did:plc:webhook-enc",
		URL:         "https://example.com/hook",
		Secret:      plaintext,
		EventFilter: "*",
		Active:      WebhookEndpointActive,
	}
	id, err := s.CreateWebhookEndpoint(ctx, e)
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	if raw := rawWebhookSecret(t, s, id); !strings.HasPrefix(raw, piiPrefix) {
		t.Errorf("on-disk secret lacks %q prefix: %q", piiPrefix, raw)
	}
	// The create response uses the caller's plaintext secret for one-time display.
	if e.Secret != plaintext {
		t.Errorf("CreateWebhookEndpoint mutated e.Secret to ciphertext: %q", e.Secret)
	}

	got, err := s.GetWebhookEndpoint(ctx, id, "")
	if err != nil {
		t.Fatalf("GetWebhookEndpoint: %v", err)
	}
	if got.Secret != plaintext {
		t.Errorf("GetWebhookEndpoint secret = %q, want plaintext %q", got.Secret, plaintext)
	}
}

func TestRotateWebhookEndpointSecret_EncryptsAtRest(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:webhook-rotate"
	e := &WebhookEndpoint{
		MemberDID:   did,
		URL:         "https://example.com/hook",
		Secret:      "init0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab",
		EventFilter: "*",
		Active:      WebhookEndpointActive,
	}
	id, err := s.CreateWebhookEndpoint(ctx, e)
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	rotated, err := s.RotateWebhookEndpointSecret(ctx, id, did)
	if err != nil {
		t.Fatalf("RotateWebhookEndpointSecret: %v", err)
	}
	if strings.HasPrefix(rotated, piiPrefix) {
		t.Errorf("rotate returned ciphertext, want plaintext: %q", rotated)
	}
	if raw := rawWebhookSecret(t, s, id); !strings.HasPrefix(raw, piiPrefix) {
		t.Errorf("on-disk secret after rotate lacks %q prefix: %q", piiPrefix, raw)
	}

	got, err := s.GetWebhookEndpoint(ctx, id, did)
	if err != nil {
		t.Fatalf("GetWebhookEndpoint: %v", err)
	}
	if got.Secret != rotated {
		t.Errorf("GetWebhookEndpoint secret = %q, want rotated plaintext %q", got.Secret, rotated)
	}
}

func TestListWebhookEndpoints_DecryptsSecret(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const did = "did:plc:webhook-list"
	const plaintext = "listsecret789abcdef0123456789abcdef0123456789abcdef0123456789abc"
	if _, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: did, URL: "https://example.com/hook", Secret: plaintext,
		EventFilter: "*", Active: WebhookEndpointActive,
	}); err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}

	list, err := s.ListWebhookEndpoints(ctx, did)
	if err != nil {
		t.Fatalf("ListWebhookEndpoints: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListWebhookEndpoints len = %d, want 1", len(list))
	}
	if list[0].Secret != plaintext {
		t.Errorf("list secret = %q, want plaintext %q", list[0].Secret, plaintext)
	}
}

func TestWebhookSecret_LegacyPlaintextPassthrough(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	const legacy = "legacyplaintextsecret_not_enc_prefixed"
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO webhook_endpoints (member_did, url, secret, event_filter, active, description, created_at, updated_at)
		 VALUES (?, ?, ?, '*', 1, '', ?, ?)`,
		"did:plc:legacy", "https://example.com/hook", legacy,
		formatTime(nowUTC()), formatTime(nowUTC()),
	)
	if err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}
	id, _ := res.LastInsertId()

	got, err := s.GetWebhookEndpoint(ctx, id, "")
	if err != nil {
		t.Fatalf("GetWebhookEndpoint legacy: %v", err)
	}
	if got.Secret != legacy {
		t.Errorf("legacy secret = %q, want passthrough %q", got.Secret, legacy)
	}
}

func TestWebhookSecretEncryptMigration(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()

	if err := s.ensureDataMigrationsTable(); err != nil {
		t.Fatalf("ensureDataMigrationsTable: %v", err)
	}
	// Opening the empty store recorded this migration before the legacy rows existed.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM data_migrations WHERE name = ?`, WebhookSecretEncrypt.Name); err != nil {
		t.Fatalf("clear migration record: %v", err)
	}

	const p1 = "plainsecretone_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const p2 = "plainsecrettwo_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	enc3, err := EncryptPII(s.piiKey, "alreadyencrypted_cccccccccccccccccccccccccccccccc")
	if err != nil {
		t.Fatalf("EncryptPII: %v", err)
	}
	for _, sec := range []string{p1, p2, enc3} {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO webhook_endpoints (member_did, url, secret, event_filter, active, description, created_at, updated_at)
			 VALUES (?, ?, ?, '*', 1, '', ?, ?)`,
			"did:plc:mig", "https://example.com/hook", sec,
			formatTime(nowUTC()), formatTime(nowUTC()),
		); err != nil {
			t.Fatalf("insert migration row: %v", err)
		}
	}

	if err := s.RunDataMigration(ctx, WebhookSecretEncrypt); err != nil {
		t.Fatalf("RunDataMigration: %v", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT secret FROM webhook_endpoints ORDER BY id`)
	if err != nil {
		t.Fatalf("select secrets: %v", err)
	}
	defer rows.Close()
	var onDisk []string
	for rows.Next() {
		var sec string
		if err := rows.Scan(&sec); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if !strings.HasPrefix(sec, piiPrefix) {
			t.Errorf("post-migration secret lacks %q prefix: %q", piiPrefix, sec)
		}
		onDisk = append(onDisk, sec)
	}
	if len(onDisk) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(onDisk))
	}

	got1, err := DecryptPII(s.piiKey, onDisk[0])
	if err != nil {
		t.Fatalf("decrypt row1: %v", err)
	}
	if got1 != p1 {
		t.Errorf("row1 round-trip = %q, want %q", got1, p1)
	}
	if onDisk[2] != enc3 {
		t.Errorf("pre-encrypted row was rewritten: got %q want %q", onDisk[2], enc3)
	}

	// Clear the test ledger record to exercise the already-encrypted filter again.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM data_migrations WHERE name = ?`, WebhookSecretEncrypt.Name); err != nil {
		t.Fatalf("clear migration record: %v", err)
	}
	if err := s.RunDataMigration(ctx, WebhookSecretEncrypt); err != nil {
		t.Fatalf("RunDataMigration re-run: %v", err)
	}
	got1again, err := DecryptPII(s.piiKey, rawWebhookSecret(t, s, 1))
	if err != nil {
		t.Fatalf("decrypt row1 after re-run: %v", err)
	}
	if got1again != p1 {
		t.Errorf("row1 corrupted by re-run: %q, want %q", got1again, p1)
	}
}
