// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"path/filepath"
	"testing"
)

func TestLegacyWebhookWildcardMigrationPreservesOriginalDeliveryScope(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := context.Background()
	secret, _ := NewWebhookSecret()
	id, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: "did:plc:legacyhook", URL: "https://example.com/legacy", Secret: secret,
		EventFilter: "*", Active: WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("CreateWebhookEndpoint: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE schema_version SET binary_marker = ''; DELETE FROM data_migrations WHERE name = ?`, LegacyWebhookWildcardDeliveryScope.Name); err != nil {
		t.Fatalf("reset migration record: %v", err)
	}
	if err := s.RunDataMigration(ctx, LegacyWebhookWildcardDeliveryScope); err != nil {
		t.Fatalf("RunDataMigration: %v", err)
	}

	legacy, err := s.GetWebhookEndpoint(ctx, id, "did:plc:legacyhook")
	if err != nil {
		t.Fatalf("GetWebhookEndpoint: %v", err)
	}
	if legacy.EventFilter != LegacyWebhookDeliveryEventFilter {
		t.Fatalf("legacy filter = %q, want %q", legacy.EventFilter, LegacyWebhookDeliveryEventFilter)
	}
	if FilterMatches(legacy.EventFilter, WebhookEventPolicyApplied) {
		t.Fatal("legacy delivery-only wildcard was silently broadened to member-health events")
	}
	if !FilterMatches(legacy.EventFilter, WebhookEventMessageComplained) {
		t.Fatal("legacy delivery-only wildcard lost an original delivery event")
	}

	newID, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
		MemberDID: "did:plc:newhook", URL: "https://example.com/new", Secret: secret,
		EventFilter: "*", Active: WebhookEndpointActive,
	})
	if err != nil {
		t.Fatalf("Create new wildcard endpoint: %v", err)
	}
	newEndpoint, err := s.GetWebhookEndpoint(ctx, newID, "did:plc:newhook")
	if err != nil {
		t.Fatalf("Get new endpoint: %v", err)
	}
	if newEndpoint.EventFilter != "*" || !FilterMatches(newEndpoint.EventFilter, WebhookEventPolicyApplied) {
		t.Fatalf("new explicit wildcard = %q, want all current events", newEndpoint.EventFilter)
	}
}

func TestLegacyWebhookWildcardMigrationIsRegisteredLast(t *testing.T) {
	if got := registeredDataMigrations[len(registeredDataMigrations)-1].Name; got != LegacyWebhookWildcardDeliveryScope.Name {
		t.Fatalf("last migration = %q, want %q", got, LegacyWebhookWildcardDeliveryScope.Name)
	}
}

func TestLegacyWebhookWildcardMigrationCannotBeSkippedAtStartup(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "global skip", env: "ATMOS_SKIP_DATA_MIGRATIONS", value: "1"},
		{name: "per-migration skip", env: perMigrationSkipEnv(LegacyWebhookWildcardDeliveryScope.Name), value: "true"},
		{name: "dry run", env: "ATMOS_DATA_MIGRATION_DRY_RUN", value: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "relay.sqlite")
			first, err := openRelayDatabase(dsn, nil, StoreOptions{})
			if err != nil {
				t.Fatalf("initial New: %v", err)
			}
			secret, err := NewWebhookSecret()
			if err != nil {
				t.Fatalf("NewWebhookSecret: %v", err)
			}
			endpointID, err := first.CreateWebhookEndpoint(t.Context(), &WebhookEndpoint{
				MemberDID: "did:plc:legacystartup", URL: "https://example.com/legacy-startup",
				Secret: secret, EventFilter: "*", Active: WebhookEndpointActive,
			})
			if err != nil {
				t.Fatalf("CreateWebhookEndpoint: %v", err)
			}
			if _, err := first.db.ExecContext(t.Context(),
				`UPDATE schema_version SET binary_marker = ''; DELETE FROM data_migrations WHERE name = ?`, LegacyWebhookWildcardDeliveryScope.Name); err != nil {
				t.Fatalf("reset migration record: %v", err)
			}
			if err := first.Close(); err != nil {
				t.Fatalf("close initial store: %v", err)
			}

			t.Setenv(tc.env, tc.value)
			reopened, err := openRelayDatabase(dsn, nil, StoreOptions{})
			if err != nil {
				t.Fatalf("New with %s=%s: %v", tc.env, tc.value, err)
			}
			defer reopened.Close()

			endpoint, err := reopened.GetWebhookEndpoint(t.Context(), endpointID, "did:plc:legacystartup")
			if err != nil {
				t.Fatalf("GetWebhookEndpoint: %v", err)
			}
			if endpoint.EventFilter != LegacyWebhookDeliveryEventFilter {
				t.Fatalf("legacy filter under %s=%s = %q, want required startup rewrite %q",
					tc.env, tc.value, endpoint.EventFilter, LegacyWebhookDeliveryEventFilter)
			}
			var recorded int
			if err := reopened.db.QueryRowContext(t.Context(),
				`SELECT COUNT(*) FROM data_migrations WHERE name = ?`, LegacyWebhookWildcardDeliveryScope.Name).Scan(&recorded); err != nil {
				t.Fatalf("migration marker: %v", err)
			}
			if recorded != 1 {
				t.Fatalf("migration marker count = %d, want 1", recorded)
			}
		})
	}
}
