// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"path/filepath"
	"testing"
)

func TestIncompleteSchemaUpgradeAddsFBLClaims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	s, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE schema_version SET binary_marker = ''; DROP TABLE fbl_report_claims`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var claimsTable int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='fbl_report_claims'`).Scan(&claimsTable); err != nil {
		t.Fatal(err)
	}
	if claimsTable != 1 {
		t.Fatalf("schema repair lost FBL claims table: count=%d", claimsTable)
	}
}
