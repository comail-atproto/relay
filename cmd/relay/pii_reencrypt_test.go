// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestPIIReencryptRejectsMissingOrPublicDatabase(t *testing.T) {
	t.Setenv("RELAY_PII_KEY", strings.Repeat("01", 32))
	path := filepath.Join(t.TempDir(), "missing.sqlite")
	var out, diag bytes.Buffer
	if runReencryptPII([]string{"--db", path, "--target", "bound"}, &out, &diag) == 0 {
		t.Fatal("missing database accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("database created")
	}
	if strings.Contains(diag.String(), path) || out.Len() != 0 {
		t.Fatal("private data in output")
	}
	if err := os.WriteFile(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if runReencryptPII([]string{"--db", path, "--target", "bound"}, &out, &diag) == 0 {
		t.Fatal("public database accepted")
	}
	if !strings.Contains(diag.String(), "private regular") || strings.Contains(diag.String(), path) || out.Len() != 0 {
		t.Fatal("missing private-file diagnostic or private data in output")
	}
}

func TestPIIReencryptPreviewsAndAppliesWithoutOAuthKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	key := bytes.Repeat([]byte{1}, 32)
	s, err := relaystoretest.OpenPathWithPIIKey(t, path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO inbound_webhook_endpoints (owner_did, url, hmac_secret, created_at) VALUES ('did:plc:command','https://example.test','private','')`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RELAY_PII_KEY", strings.Repeat("01", 32))
	t.Setenv("RELAY_OAUTH_DEK", "invalid")
	for _, apply := range []bool{false, true} {
		args := []string{"--db", path, "--target", "bound", "--batch-size", "1"}
		if apply {
			args = append(args, "--apply")
		}
		var out, diag bytes.Buffer
		if runReencryptPII(args, &out, &diag) != 0 {
			t.Fatal("migration command failed", diag.String())
		}
		if !strings.Contains(diag.String(), "Writer shutdown is not verified") {
			t.Fatal("missing writer-quiescence notice")
		}
		var p relaystore.PIIBatchProgress
		if json.Unmarshal(out.Bytes(), &p) != nil || p.Selected != 1 || strings.Contains(out.String(), "private") {
			t.Fatal("invalid progress")
		}
		if apply && (p.Updated != 1 || p.Remaining != 0) || !apply && (p.Updated != 0 || p.Remaining != 1) {
			t.Fatalf("unexpected progress %+v", p)
		}
	}
}
