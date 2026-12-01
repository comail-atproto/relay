// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
)

func TestCreateAlias_CatchAllLocalpart(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	a, err := s.CreateAlias(ctx, "did:plc:catch", "*", "example.com", "catch@inbox.example")
	if err != nil {
		t.Fatalf("CreateAlias catch-all: %v", err)
	}
	if a.LocalPart != "*" {
		t.Errorf("localpart = %q, want *", a.LocalPart)
	}
	if !a.Enabled || a.Revoked() {
		t.Errorf("catch-all must be enabled and unrevoked: %+v", a)
	}

	got, found, err := s.ResolveAlias(ctx, "*", "example.com")
	if err != nil {
		t.Fatalf("ResolveAlias catch-all: %v", err)
	}
	if !found {
		t.Fatal("catch-all alias not found")
	}
	if got.ID != a.ID || got.TargetEmail != "catch@inbox.example" {
		t.Errorf("resolved catch-all mismatch: %+v", got)
	}
}

func TestCreateAlias_CatchAllMixedWithOtherCharsRejected(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	for _, lp := range []string{"a*", "*b", "a*b", "*.*", "a*@b"} {
		_, err := s.CreateAlias(ctx, "did:plc:val", lp, "example.com", "x@y.example")
		if !errors.Is(err, ErrInvalidAliasLocalpart) {
			t.Errorf("localpart %q: err = %v, want ErrInvalidAliasLocalpart", lp, err)
		}
	}
}

func TestCreateAlias_SecondCatchAllForSameDomainRejected(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	if _, err := s.CreateAlias(ctx, "did:plc:first", "*", "example.com", "a@b.example"); err != nil {
		t.Fatalf("first catch-all: %v", err)
	}

	if _, err := s.CreateAlias(ctx, "did:plc:second", "*", "example.com", "c@d.example"); !errors.Is(err, ErrAliasExists) {
		t.Errorf("second catch-all same domain: err = %v, want ErrAliasExists", err)
	}

	if _, err := s.CreateAlias(ctx, "did:plc:first", "*", "other.example", "e@f.example"); err != nil {
		t.Errorf("catch-all on different domain: %v", err)
	}
}

func TestResolveAlias_ExactBeatsCatchAll(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	exact, err := s.CreateAlias(ctx, "did:plc:both", "shop", "example.com", "exact@inbox.example")
	if err != nil {
		t.Fatalf("create exact: %v", err)
	}
	catch, err := s.CreateAlias(ctx, "did:plc:both", "*", "example.com", "catchall@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}

	got, found, err := s.ResolveAlias(ctx, "shop", "example.com")
	if err != nil {
		t.Fatalf("ResolveAlias: %v", err)
	}
	if !found {
		t.Fatal("expected a hit")
	}
	if got.ID != exact.ID {
		t.Errorf("exact match must win: got id=%d (catch-all id=%d), want exact id=%d",
			got.ID, catch.ID, exact.ID)
	}
	if got.TargetEmail != "exact@inbox.example" {
		t.Errorf("exact target must win: got %q, want exact@inbox.example", got.TargetEmail)
	}
}

func TestResolveAlias_CatchAllRoutesArbitraryLocalpart(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	catch, err := s.CreateAlias(ctx, "did:plc:catch", "*", "example.com", "catchall@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}

	for _, lp := range []string{"anything", "replies+abc123", "discourse-notify-xyz", "x"} {
		got, found, err := s.ResolveAlias(ctx, lp, "example.com")
		if err != nil {
			t.Fatalf("ResolveAlias %s: %v", lp, err)
		}
		if !found {
			t.Errorf("catch-all must route %s@example.com: found=false", lp)
		}
		if got.ID != catch.ID {
			t.Errorf("catch-all id mismatch for %s: got %d, want %d", lp, got.ID, catch.ID)
		}
		if got.TargetEmail != "catchall@inbox.example" {
			t.Errorf("target for %s: got %q, want catchall@inbox.example", lp, got.TargetEmail)
		}
	}
}

func TestResolveAlias_DisabledCatchAllFailsClosed(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	catch, err := s.CreateAlias(ctx, "did:plc:dis", "*", "example.com", "catchall@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE email_aliases SET enabled = 0 WHERE id = ?`, catch.ID); err != nil {
		t.Fatalf("disable catch-all: %v", err)
	}

	got, found, err := s.ResolveAlias(ctx, "anything", "example.com")
	if err != nil {
		t.Fatalf("disabled catch-all: %v", err)
	}
	if found {
		t.Error("disabled catch-all must not resolve")
	}
	if got != (Alias{}) {
		t.Errorf("disabled catch-all must return zero Alias, got %+v", got)
	}
}

func TestResolveAlias_RevokedCatchAllFailsClosed(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	catch, err := s.CreateAlias(ctx, "did:plc:rev", "*", "example.com", "catchall@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:rev", catch.ID); err != nil {
		t.Fatalf("revoke catch-all: %v", err)
	}

	got, found, err := s.ResolveAlias(ctx, "anything", "example.com")
	if err != nil {
		t.Fatalf("revoked catch-all: %v", err)
	}
	if found {
		t.Error("revoked catch-all must not resolve")
	}
	if got != (Alias{}) {
		t.Errorf("revoked catch-all must return zero Alias, got %+v", got)
	}
}

func TestResolveAlias_MissByteIdentical(t *testing.T) {
	s := testAliasStore(t)

	got, found, err := s.ResolveAlias(context.Background(), "ghost", "nowhere.example")
	if err != nil {
		t.Fatalf("ResolveAlias: %v", err)
	}
	if found {
		t.Error("missing alias resolved found=true")
	}
	if got != (Alias{}) {
		t.Errorf("missing alias must return zero Alias, got %+v", got)
	}
}

func TestResolveAlias_CatchAllOnDifferentDomainDoesNotLeak(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	if _, err := s.CreateAlias(ctx, "did:plc:x", "*", "example.com", "catch@inbox.example"); err != nil {
		t.Fatalf("create catch-all: %v", err)
	}

	got, found, err := s.ResolveAlias(ctx, "anything", "other.example")
	if err != nil {
		t.Fatalf("ResolveAlias: %v", err)
	}
	if found {
		t.Error("catch-all on example.com must not route other.example")
	}
	if got != (Alias{}) {
		t.Errorf("cross-domain catch-all miss must return zero Alias, got %+v", got)
	}
}

// Inactive exact aliases allow a live catch-all to handle the same address.
func TestResolveAlias_DisabledExactFallsBackToCatchAll(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	exact, err := s.CreateAlias(ctx, "did:plc:fb", "shop", "example.com", "exact@inbox.example")
	if err != nil {
		t.Fatalf("create exact: %v", err)
	}
	catch, err := s.CreateAlias(ctx, "did:plc:fb", "*", "example.com", "catchall@inbox.example")
	if err != nil {
		t.Fatalf("create catch-all: %v", err)
	}

	got, found, _ := s.ResolveAlias(ctx, "shop", "example.com")
	if !found || got.ID != exact.ID {
		t.Fatalf("exact must win when enabled: found=%v id=%d", found, got.ID)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE email_aliases SET enabled = 0 WHERE id = ?`, exact.ID); err != nil {
		t.Fatalf("disable exact: %v", err)
	}
	got, found, _ = s.ResolveAlias(ctx, "shop", "example.com")
	if !found {
		t.Fatal("catch-all must route when exact is disabled")
	}
	if got.ID != catch.ID {
		t.Errorf("catch-all must take over: got id=%d, want catch id=%d", got.ID, catch.ID)
	}
}
