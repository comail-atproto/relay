// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"path/filepath"
	"testing"
)

func unsetInboundFlag(t *testing.T) {
	t.Helper()
}

func TestInboundWebhooksMigration_AlwaysMigrates_FlagUnset(t *testing.T) {
	unsetInboundFlag(t)
	s := newTempStore(t)

	if !tableExists(t, s, "inbound_webhook_endpoints") {
		t.Error("flag off: inbound_webhook_endpoints table must exist (schema decoupled, #1545)")
	}
	if !tableExists(t, s, "inbound_webhook_deliveries") {
		t.Error("flag off: inbound_webhook_deliveries table must exist")
	}
	if n := dataMigrationRecordCount(t, s, InboundWebhooksSchema.Name); n != 1 {
		t.Errorf("flag off: migration must be recorded once, got %d row(s)", n)
	}
}

func TestInboundWebhooksMigration_AlwaysMigrates_FlagExplicitFalse(t *testing.T) {
	s := newTempStore(t)

	if !tableExists(t, s, "inbound_webhook_endpoints") {
		t.Error("flag=0: inbound_webhook_endpoints table must exist (#1545)")
	}
	if n := dataMigrationRecordCount(t, s, InboundWebhooksSchema.Name); n != 1 {
		t.Errorf("flag=0: migration must be recorded once, got %d row(s)", n)
	}
}

func TestInboundWebhooksMigration_AppliesOnExistingDBAndIdempotent(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "test.db")
	unsetInboundFlag(t)

	s1, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatalf("boot 1: %v", err)
	}
	if !tableExists(t, s1, "inbound_webhook_endpoints") {
		t.Fatal("boot 1: inbound_webhook_endpoints must exist (schema always migrates)")
	}
	if !tableExists(t, s1, "inbound_webhook_deliveries") {
		t.Error("boot 1: inbound_webhook_deliveries table missing")
	}
	if !indexExists(t, s1, "idx_inbound_webhook_endpoints_did") {
		t.Error("boot 1: idx_inbound_webhook_endpoints_did missing")
	}
	if !indexExists(t, s1, "idx_inbound_webhook_deliveries_due") {
		t.Error("boot 1: idx_inbound_webhook_deliveries_due missing")
	}
	if n := dataMigrationRecordCount(t, s1, InboundWebhooksSchema.Name); n != 1 {
		t.Errorf("boot 1: data_migrations record count = %d, want 1", n)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close boot 1: %v", err)
	}

	for _, boot := range []int{2, 3} {
		s, err := openRelayDatabase(dsn, nil, StoreOptions{})
		if err != nil {
			t.Fatalf("boot %d: %v", boot, err)
		}
		if n := dataMigrationRecordCount(t, s, InboundWebhooksSchema.Name); n != 1 {
			t.Errorf("boot %d: data_migrations record count = %d, want 1", boot, n)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("close boot %d: %v", boot, err)
		}
	}
}

func TestInboundWebhooksMigration_Registered(t *testing.T) {
	for _, m := range registeredDataMigrations {
		if m.Name == InboundWebhooksSchema.Name {
			return
		}
	}
	t.Errorf("InboundWebhooksSchema (%q) not registered in registeredDataMigrations", InboundWebhooksSchema.Name)
}

func tableExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name,
	).Scan(&n); err != nil {
		t.Fatalf("sqlite_master table lookup %s: %v", name, err)
	}
	return n > 0
}

func indexExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name,
	).Scan(&n); err != nil {
		t.Fatalf("sqlite_master index lookup %s: %v", name, err)
	}
	return n > 0
}
