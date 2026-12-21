// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func testAliasStore(t *testing.T) *Store {
	t.Helper()
	return testStore(t)
}

func TestCreateAlias_LowercasesAndResolvesRoundTrip(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	a, err := s.CreateAlias(ctx, "did:plc:alias1", "Alice.Smith", "ExAmple.com", "real@inbox.example.net")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}
	if a.ID == 0 {
		t.Error("CreateAlias returned zero ID")
	}
	if a.LocalPart != "alice.smith" || a.Domain != "example.com" {
		t.Errorf("CreateAlias must lowercase localpart+domain, got %q@%q", a.LocalPart, a.Domain)
	}
	if !a.Enabled || a.Revoked() {
		t.Errorf("new alias must be enabled and unrevoked: %+v", a)
	}
	if a.TargetEmail != "real@inbox.example.net" {
		t.Errorf("target = %q", a.TargetEmail)
	}
	if a.CreatedAt.IsZero() {
		t.Error("CreatedAt not stamped")
	}

	got, found, err := s.ResolveAlias(ctx, "ALICE.SMITH", "EXAMPLE.COM")
	if err != nil {
		t.Fatalf("ResolveAlias: %v", err)
	}
	if !found {
		t.Fatal("ResolveAlias: alias not found")
	}
	if got.ID != a.ID || got.DID != "did:plc:alias1" || got.TargetEmail != "real@inbox.example.net" {
		t.Errorf("resolved alias mismatch: %+v", got)
	}
}

func TestCreateAlias_DuplicateRejectedTyped(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	if _, err := s.CreateAlias(ctx, "did:plc:dup", "shared", "example.com", "a@b.example"); err != nil {
		t.Fatalf("first create: %v", err)
	}

	if _, err := s.CreateAlias(ctx, "did:plc:dup", "shared", "example.com", "a@b.example"); !errors.Is(err, ErrAliasExists) {
		t.Errorf("exact duplicate: err = %v, want ErrAliasExists", err)
	}
	if _, err := s.CreateAlias(ctx, "did:plc:other", "SHARED", "Example.COM", "c@d.example"); !errors.Is(err, ErrAliasExists) {
		t.Errorf("case-variant duplicate: err = %v, want ErrAliasExists", err)
	}

	if _, err := s.CreateAlias(ctx, "did:plc:dup", "shared", "other.example", "a@b.example"); err != nil {
		t.Errorf("same localpart, different domain: %v", err)
	}
	if _, err := s.CreateAlias(ctx, "did:plc:dup", "shared2", "example.com", "a@b.example"); err != nil {
		t.Errorf("different localpart, same domain: %v", err)
	}
}

func TestCreateAlias_RestoresSameOwnerRevokedRow(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()
	const did, domain = "did:plc:restoreowner", "example.com"
	insertTestMemberWithDomain(t, s, did, domain)

	created, err := s.CreateAlias(ctx, did, "Handle", "Example.COM", "old@inbox.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	forwardedAt := "2026-08-20T12:30:00Z"
	if _, err := s.db.ExecContext(ctx,
		`UPDATE alias_mail_state SET last_forwarded_at = ?, bounce_count = 3 WHERE alias_id = ?`,
		forwardedAt, created.ID,
	); err != nil {
		t.Fatalf("seed history: %v", err)
	}
	if err := s.RevokeAlias(ctx, created.DID, created.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	var allocationState string
	if err := s.db.QueryRowContext(ctx,
		`SELECT state FROM address_allocations WHERE domain = ? AND localpart = ?`,
		created.Domain, created.LocalPart,
	).Scan(&allocationState); err != nil {
		t.Fatalf("read revoked allocation: %v", err)
	}
	if allocationState != "released" {
		t.Fatalf("revoked allocation state = %q, want released", allocationState)
	}

	md, err := s.GetMemberDomain(ctx, domain)
	if err != nil || md == nil {
		t.Fatalf("read domain before deletion: %v", err)
	}
	if err := s.DeleteMemberDomain(ctx, did, domain); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertMemberDomain(ctx, md); err != nil {
		t.Fatal(err)
	}
	restored, err := s.CreateAlias(ctx, created.DID, "HANDLE", "example.com", "new@inbox.example")
	if err != nil {
		t.Fatalf("restore through CreateAlias: %v", err)
	}
	if restored.ID != created.ID || restored.DID != created.DID || restored.LocalPart != created.LocalPart || restored.Domain != created.Domain {
		t.Fatalf("restore replaced alias identity: before=%+v after=%+v", created, restored)
	}
	if restored.CreatedAt.Format(time.RFC3339) != created.CreatedAt.Format(time.RFC3339) {
		t.Fatalf("restore changed created_at: before=%v after=%v", created.CreatedAt, restored.CreatedAt)
	}
	if restored.TargetEmail != "new@inbox.example" || !restored.Enabled || restored.Revoked() {
		t.Fatalf("restored alias = %+v", restored)
	}
	if restored.BounceCount != 3 {
		t.Errorf("restored bounce count = %d, want 3", restored.BounceCount)
	}
	if restored.LastForwardedAt.Format(time.RFC3339) != forwardedAt {
		t.Errorf("restored last-forwarded time = %v, want %s", restored.LastForwardedAt, forwardedAt)
	}

	var allocationDID, allocationKind string
	if err := s.db.QueryRowContext(ctx,
		`SELECT claimant_did, kind, state FROM address_allocations WHERE domain = ? AND localpart = ?`,
		restored.Domain, restored.LocalPart,
	).Scan(&allocationDID, &allocationKind, &allocationState); err != nil {
		t.Fatalf("read restored allocation: %v", err)
	}
	if allocationDID != created.DID || allocationKind != "alias" || allocationState != "active" {
		t.Fatalf("restored allocation = did=%q kind=%q state=%q", allocationDID, allocationKind, allocationState)
	}

	rows, err := s.ListAliasesByMember(ctx, created.DID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("restore inserted a duplicate row: got %d aliases", len(rows))
	}
	resolved, found, err := s.ResolveAlias(ctx, "handle", "example.com")
	if err != nil || !found || resolved.ID != created.ID || resolved.TargetEmail != "new@inbox.example" {
		t.Fatalf("resolve restored alias: alias=%+v found=%v err=%v", resolved, found, err)
	}
}

func TestCreateAlias_RevokedCrossOwnerAndReallocatedAddressStayBlocked(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	created, err := s.CreateAlias(ctx, "did:plc:original", "reserved", "example.com", "old@inbox.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.RevokeAlias(ctx, created.DID, created.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := s.CreateAlias(ctx, "did:plc:other", "RESERVED", "Example.COM", "attacker@inbox.example"); !errors.Is(err, ErrAliasExists) {
		t.Fatalf("cross-owner restore err = %v, want ErrAliasExists", err)
	}

	if _, err := s.db.ExecContext(ctx,
		`UPDATE address_allocations SET claimant_did = ?, state = 'active' WHERE domain = ? AND localpart = ?`,
		"did:plc:otherowner", created.Domain, created.LocalPart,
	); err != nil {
		t.Fatalf("reallocate address: %v", err)
	}
	if _, err := s.CreateAlias(ctx, created.DID, created.LocalPart, created.Domain, "new@inbox.example"); !errors.Is(err, ErrAliasExists) {
		t.Fatalf("restore over another active allocation err = %v, want ErrAliasExists", err)
	}

	rows, err := s.ListAliasesByMember(ctx, created.DID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].Enabled || !rows[0].Revoked() || rows[0].TargetEmail != "old@inbox.example" {
		t.Fatalf("blocked restore changed tombstone: %+v", rows)
	}
}

func TestCreateAlias_LocalpartValidation(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	invalid := []struct {
		name, localpart string
	}{
		{"empty", ""},
		{"too long (65)", strings.Repeat("a", 65)},
		{"leading dot", ".lead"},
		{"trailing dot", "trail."},
		{"lone dot", "."},
		{"space", "with space"},
		{"at sign", "ab@cd"},
		{"slash", "a/b"},
		{"plus", "a+tag"},
		{"non-ascii", "café"},
	}
	for _, tc := range invalid {
		if _, err := s.CreateAlias(ctx, "did:plc:val", tc.localpart, "example.com", "x@y.example"); !errors.Is(err, ErrInvalidAliasLocalpart) {
			t.Errorf("%s (%q): err = %v, want ErrInvalidAliasLocalpart", tc.name, tc.localpart, err)
		}
	}

	valid := []struct {
		name, localpart string
	}{
		{"single char", "a"},
		{"max length (64)", strings.Repeat("b", 64)},
		{"full charset", "a9._-z"},
		{"uppercase lowered before validation", "MixedCase"},
		{"digits only", "12345"},
	}
	for _, tc := range valid {
		if _, err := s.CreateAlias(ctx, "did:plc:val", tc.localpart, tc.name+".example.com", "x@y.example"); err != nil {
			t.Errorf("%s (%q): unexpected err %v", tc.name, tc.localpart, err)
		}
	}
}

func TestCreateAlias_RequiredFields(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	if _, err := s.CreateAlias(ctx, "", "ok", "example.com", "x@y.example"); err == nil {
		t.Error("empty did must be rejected")
	}
	if _, err := s.CreateAlias(ctx, "did:plc:req", "ok", "", "x@y.example"); err == nil {
		t.Error("empty domain must be rejected")
	}
	if _, err := s.CreateAlias(ctx, "did:plc:req", "ok", "example.com", ""); err == nil {
		t.Error("empty target must be rejected")
	}
}

func TestUpdateAliasTarget_PreservesAliasIdentityAndHistory(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	created, err := s.CreateAlias(ctx, "did:plc:updateowner", "support", "example.com", "old@inbox.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	forwardedAt := "2026-08-20T12:30:00Z"
	if _, err := s.db.ExecContext(ctx,
		`UPDATE alias_mail_state SET last_forwarded_at = ?, bounce_count = 3 WHERE alias_id = ?`,
		forwardedAt, created.ID,
	); err != nil {
		t.Fatalf("seed history: %v", err)
	}

	updated, err := s.UpdateAliasTarget(ctx, "did:plc:updateowner", created.ID, "new@inbox.example")
	if err != nil {
		t.Fatalf("UpdateAliasTarget: %v", err)
	}
	if updated.ID != created.ID || updated.DID != created.DID || updated.LocalPart != created.LocalPart || updated.Domain != created.Domain {
		t.Errorf("alias identity changed: before=%+v after=%+v", created, updated)
	}
	if updated.CreatedAt.Format(time.RFC3339) != created.CreatedAt.Format(time.RFC3339) {
		t.Errorf("created_at changed: before=%v after=%v", created.CreatedAt, updated.CreatedAt)
	}
	if updated.TargetEmail != "new@inbox.example" || !updated.Enabled || updated.Revoked() {
		t.Errorf("updated alias state = %+v", updated)
	}
	if updated.LastForwardedAt.Format(time.RFC3339) != forwardedAt || updated.BounceCount != 3 {
		t.Errorf("delivery history changed: %+v", updated)
	}

	resolved, found, err := s.ResolveAlias(ctx, "support", "example.com")
	if err != nil || !found {
		t.Fatalf("resolve after update: found=%v err=%v", found, err)
	}
	if resolved.TargetEmail != "new@inbox.example" {
		t.Errorf("resolved target = %q, want new@inbox.example", resolved.TargetEmail)
	}
}

func TestUpdateAliasTarget_RejectsMissingCrossOwnerAndInactive(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	active, err := s.CreateAlias(ctx, "did:plc:updateowner", "active", "example.com", "active@inbox.example")
	if err != nil {
		t.Fatalf("create active: %v", err)
	}
	revoked, err := s.CreateAlias(ctx, "did:plc:updateowner", "revoked", "example.com", "revoked@inbox.example")
	if err != nil {
		t.Fatalf("create revoked: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:updateowner", revoked.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	disabled, err := s.CreateAlias(ctx, "did:plc:updateowner", "disabled", "example.com", "disabled@inbox.example")
	if err != nil {
		t.Fatalf("create disabled: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE email_aliases SET enabled = 0 WHERE id = ?`, disabled.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}

	for _, tc := range []struct {
		name string
		did  string
		id   int64
	}{
		{name: "missing", did: "did:plc:updateowner", id: 999999},
		{name: "cross owner", did: "did:plc:attacker", id: active.ID},
		{name: "revoked", did: "did:plc:updateowner", id: revoked.ID},
		{name: "disabled", did: "did:plc:updateowner", id: disabled.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.UpdateAliasTarget(ctx, tc.did, tc.id, "changed@inbox.example"); !errors.Is(err, ErrAliasNotFound) {
				t.Fatalf("err = %v, want ErrAliasNotFound", err)
			}
		})
	}

	resolved, found, err := s.ResolveAlias(ctx, "active", "example.com")
	if err != nil || !found {
		t.Fatalf("active alias after rejected updates: found=%v err=%v", found, err)
	}
	if resolved.TargetEmail != "active@inbox.example" {
		t.Errorf("cross-owner update changed target to %q", resolved.TargetEmail)
	}
}

func TestResolveAlias_MissingReturnsNotFoundNoError(t *testing.T) {
	s := testAliasStore(t)
	a, found, err := s.ResolveAlias(context.Background(), "ghost", "example.com")
	if err != nil {
		t.Fatalf("ResolveAlias: %v", err)
	}
	if found {
		t.Error("missing alias resolved found=true")
	}
	if a != (Alias{}) {
		t.Errorf("missing alias must return zero Alias, got %+v", a)
	}
}

// Without a live catch-all, missing, revoked, and disabled aliases return the
// same empty result.
func TestResolveAlias_RevokedAndDisabledIndistinguishableFromMissing(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	revoked, err := s.CreateAlias(ctx, "did:plc:hide", "revoked", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create revoked: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:hide", revoked.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	disabled, err := s.CreateAlias(ctx, "did:plc:hide", "disabled", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create disabled: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE email_aliases SET enabled = 0 WHERE id = ?`, disabled.ID); err != nil {
		t.Fatalf("disable row: %v", err)
	}

	for _, lp := range []string{"revoked", "disabled", "missing"} {
		a, found, err := s.ResolveAlias(ctx, lp, "example.com")
		if err != nil {
			t.Fatalf("resolve %s: %v", lp, err)
		}
		if found {
			t.Errorf("resolve %s: found=true, want false", lp)
		}
		if a != (Alias{}) {
			t.Errorf("resolve %s: non-zero Alias %+v leaks existence", lp, a)
		}
	}
}

func TestRevokeAlias_OwnerScoped(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	a, err := s.CreateAlias(ctx, "did:plc:owner", "mine", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := s.RevokeAlias(ctx, "did:plc:attacker", a.ID); !errors.Is(err, ErrAliasNotFound) {
		t.Errorf("cross-member revoke: err = %v, want ErrAliasNotFound", err)
	}
	if _, found, err := s.ResolveAlias(ctx, "mine", "example.com"); err != nil || !found {
		t.Errorf("alias must survive cross-member revoke attempt: found=%v err=%v", found, err)
	}

	if err := s.RevokeAlias(ctx, "did:plc:owner", 999_999); !errors.Is(err, ErrAliasNotFound) {
		t.Errorf("nonexistent id: err = %v, want ErrAliasNotFound", err)
	}
}

func TestRevokeAlias_IdempotentAndHidesFromResolve(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	a, err := s.CreateAlias(ctx, "did:plc:rev", "gone", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:rev", a.ID); err != nil {
		t.Fatalf("first revoke: %v", err)
	}

	if _, found, err := s.ResolveAlias(ctx, "gone", "example.com"); err != nil || found {
		t.Errorf("revoked alias resolved: found=%v err=%v", found, err)
	}

	// Fix the tombstone time so a repeated revoke must preserve it.
	pinned := "2020-01-01T00:00:00Z"
	if _, err := s.db.ExecContext(ctx, `UPDATE email_aliases SET revoked_at = ? WHERE id = ?`, pinned, a.ID); err != nil {
		t.Fatalf("pin revoked_at: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:rev", a.ID); err != nil {
		t.Errorf("second revoke must be idempotent, got %v", err)
	}

	list, err := s.ListAliasesByMember(ctx, "did:plc:rev")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	got := list[0]
	if got.Enabled {
		t.Error("revoked alias must have enabled=false")
	}
	want, _ := time.Parse(time.RFC3339, pinned)
	if !got.RevokedAt.Equal(want) {
		t.Errorf("revoked_at moved on re-revoke: got %v, want %v", got.RevokedAt, want)
	}
}

func TestListAliasesByMember_ScopedAndIncludesRevoked(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	a1, err := s.CreateAlias(ctx, "did:plc:lister", "first", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	a2, err := s.CreateAlias(ctx, "did:plc:lister", "second", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	if _, err := s.CreateAlias(ctx, "did:plc:neighbor", "third", "example.com", "z@w.example"); err != nil {
		t.Fatalf("create neighbor: %v", err)
	}
	if err := s.RevokeAlias(ctx, "did:plc:lister", a1.ID); err != nil {
		t.Fatalf("revoke first: %v", err)
	}

	list, err := s.ListAliasesByMember(ctx, "did:plc:lister")
	if err != nil {
		t.Fatalf("ListAliasesByMember: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list len = %d, want 2 (revoked rows included for audit)", len(list))
	}
	if list[0].ID != a1.ID || list[1].ID != a2.ID {
		t.Errorf("list order: got [%d %d], want oldest-first [%d %d]", list[0].ID, list[1].ID, a1.ID, a2.ID)
	}
	if !list[0].Revoked() || list[0].Enabled {
		t.Errorf("revoked alias state wrong in list: %+v", list[0])
	}

	empty, err := s.ListAliasesByMember(ctx, "did:plc:nobody")
	if err != nil {
		t.Fatalf("list nobody: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("unknown member list len = %d, want 0", len(empty))
	}
}

func TestIncrementAliasBounce_AndTouchForwarded(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := context.Background()

	insertTestMemberWithDomain(t, s, "did:plc:stats", "example.com")
	a, err := s.CreateAlias(ctx, "did:plc:stats", "stats", "example.com", "x@y.example")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if a.BounceCount != 0 || !a.LastForwardedAt.IsZero() {
		t.Fatalf("fresh alias stats wrong: %+v", a)
	}

	before := time.Now().UTC().Add(-time.Second)
	if err := s.IncrementAliasBounce(ctx, a.ID); err != nil {
		t.Fatalf("bounce 1: %v", err)
	}
	if err := s.IncrementAliasBounce(ctx, a.ID); err != nil {
		t.Fatalf("bounce 2: %v", err)
	}
	if err := s.TouchAliasForwarded(ctx, a.ID); err != nil {
		t.Fatalf("touch: %v", err)
	}

	list, err := s.ListAliasesByMember(ctx, "did:plc:stats")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list len = %d, want 1", len(list))
	}
	got := list[0]
	if got.BounceCount != 2 {
		t.Errorf("bounce_count = %d, want 2", got.BounceCount)
	}
	if got.LastForwardedAt.IsZero() || got.LastForwardedAt.Before(before) {
		t.Errorf("last_forwarded_at = %v, want recent timestamp", got.LastForwardedAt)
	}

	if err := s.IncrementAliasBounce(ctx, 999_999); err != nil {
		t.Errorf("bounce on unknown id: %v", err)
	}
	if err := s.TouchAliasForwarded(ctx, 999_999); err != nil {
		t.Errorf("touch on unknown id: %v", err)
	}
}

func TestAddressRulesLeaveExactWebhookMailOutOfCatchAll(t *testing.T) {
	s := testAliasStore(t)
	ctx := t.Context()
	const domain, did = "example.com", "did:plc:owner"
	insertTestMemberWithDomain(t, s, did, domain)
	if _, err := s.CreateAlias(ctx, did, "*", domain, "a@example.net,b@example.net"); err != nil {
		t.Fatal(err)
	}
	endpoint, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{OwnerDID: did, URL: "https://example.net/hook"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateInboundRoute(ctx, &InboundRoute{OwnerDID: did, MatchDomain: domain, MatchLocalpart: "events", WebhookEndpointID: endpoint}); err != nil {
		t.Fatal(err)
	}
	check := func(local string, want bool) {
		t.Helper()
		alias, found, err := s.ResolveAlias(ctx, local, domain)
		if err != nil || found != want || (found && alias.TargetEmail != "a@example.net,b@example.net") {
			t.Errorf("email rule for %s: %q, found %v, err %v", local, alias.TargetEmail, found, err)
		}
	}
	check("events", true)
	if _, err := s.db.ExecContext(ctx, `UPDATE domain_inbound_modes SET effective_mode='forward_all',desired_mode='forward_all' WHERE domain=?`, domain); err != nil {
		t.Fatal(err)
	}
	check("events", false)
	check("other", true)
}
