// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

func TestOperatorRole_GrantRevokeLookup(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:op1"

	// Unknown DID → empty role, no error (fail-closed: not an operator).
	if role, err := s.OperatorRole(ctx, did); err != nil || role != "" {
		t.Fatalf("OperatorRole(unknown) = (%q,%v), want (\"\",nil)", role, err)
	}

	if err := s.GrantOperatorRole(ctx, did, "operator", "did:plc:admin"); err != nil {
		t.Fatalf("GrantOperatorRole: %v", err)
	}
	if role, err := s.OperatorRole(ctx, did); err != nil || role != "operator" {
		t.Fatalf("OperatorRole = (%q,%v), want (operator,nil)", role, err)
	}

	// Re-grant updates the role in place (idempotent upsert).
	if err := s.GrantOperatorRole(ctx, did, "admin", "did:plc:admin"); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	if role, _ := s.OperatorRole(ctx, did); role != "admin" {
		t.Fatalf("after re-grant role = %q, want admin", role)
	}

	// Revoke removes the grant.
	if err := s.RevokeOperatorRole(ctx, did, "did:plc:admin"); err != nil {
		t.Fatalf("RevokeOperatorRole: %v", err)
	}
	if role, _ := s.OperatorRole(ctx, did); role != "" {
		t.Fatalf("after revoke role = %q, want empty", role)
	}

	// Audit trail survives the deleted grant: grant ×2 + revoke ×1 = 3 rows.
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM operator_role_audit WHERE did = ?`, did).Scan(&n); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if n != 3 {
		t.Errorf("audit rows = %d, want 3", n)
	}
}

func TestOperatorRole_Validation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.GrantOperatorRole(ctx, "", "admin", ""); err == nil {
		t.Error("empty did should error")
	}
	if err := s.GrantOperatorRole(ctx, "did:plc:x", "", ""); err == nil {
		t.Error("empty role should error")
	}
	if err := s.RevokeOperatorRole(ctx, "", ""); err == nil {
		t.Error("empty did should error on revoke")
	}
}

func TestSeedOperatorRoles_Idempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	boot := map[string]string{"did:plc:owner": "admin", "did:plc:two": "viewer"}

	n, err := s.SeedOperatorRoles(ctx, boot)
	if err != nil || n != 2 {
		t.Fatalf("first seed = (%d,%v), want (2,nil)", n, err)
	}

	// A runtime role change must NOT be clobbered by a re-seed on restart.
	if err := s.GrantOperatorRole(ctx, "did:plc:owner", "viewer", "did:plc:someadmin"); err != nil {
		t.Fatalf("grant: %v", err)
	}
	n, err = s.SeedOperatorRoles(ctx, boot)
	if err != nil || n != 0 {
		t.Fatalf("re-seed = (%d,%v), want (0,nil) — nothing new", n, err)
	}
	if role, _ := s.OperatorRole(ctx, "did:plc:owner"); role != "viewer" {
		t.Errorf("re-seed clobbered runtime change: role = %q, want viewer", role)
	}

	// nil/empty bootstrap is a no-op.
	if n, err := s.SeedOperatorRoles(ctx, nil); err != nil || n != 0 {
		t.Fatalf("nil seed = (%d,%v), want (0,nil)", n, err)
	}
}

// A revoke must survive restarts even while the DID is still listed in the
// bootstrap: re-seeding on boot must not resurrect it.
func TestSeedOperatorRoles_RevokeSurvivesReseed(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	boot := map[string]string{"did:plc:owner": "admin", "did:plc:two": "viewer"}

	if n, err := s.SeedOperatorRoles(ctx, boot); err != nil || n != 2 {
		t.Fatalf("first seed = (%d,%v), want (2,nil)", n, err)
	}
	if err := s.RevokeOperatorRole(ctx, "did:plc:two", "did:plc:owner"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// Simulated restart: same bootstrap list, seeded again.
	n, err := s.SeedOperatorRoles(ctx, boot)
	if err != nil || n != 0 {
		t.Fatalf("re-seed after revoke = (%d,%v), want (0,nil)", n, err)
	}
	if role, err := s.OperatorRole(ctx, "did:plc:two"); err != nil || role != "" {
		t.Fatalf("revoked DID after re-seed: role = (%q,%v), want (\"\",nil)", role, err)
	}
	// The never-revoked bootstrap owner is untouched.
	if role, _ := s.OperatorRole(ctx, "did:plc:owner"); role != "admin" {
		t.Errorf("owner role = %q, want admin", role)
	}
	// No bootstrap grant is recorded for the skipped DID: grant + revoke only.
	var grants int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM operator_role_audit WHERE did = ? AND action = 'grant'`,
		"did:plc:two").Scan(&grants); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if grants != 1 {
		t.Errorf("grant audit rows for revoked DID = %d, want 1", grants)
	}

	// A second restart still keeps it revoked.
	if n, err := s.SeedOperatorRoles(ctx, boot); err != nil || n != 0 {
		t.Fatalf("second re-seed = (%d,%v), want (0,nil)", n, err)
	}
	if role, _ := s.OperatorRole(ctx, "did:plc:two"); role != "" {
		t.Errorf("revoked DID after second re-seed: role = %q, want empty", role)
	}
}

// An explicit runtime re-grant after a revoke is honoured, and a later
// re-seed neither clobbers it nor treats the DID as revoked.
func TestSeedOperatorRoles_RegrantAfterRevoke(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	boot := map[string]string{"did:plc:owner": "admin"}

	if _, err := s.SeedOperatorRoles(ctx, boot); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := s.RevokeOperatorRole(ctx, "did:plc:owner", "did:plc:other"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := s.GrantOperatorRole(ctx, "did:plc:owner", "viewer", "did:plc:other"); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	if n, err := s.SeedOperatorRoles(ctx, boot); err != nil || n != 0 {
		t.Fatalf("re-seed = (%d,%v), want (0,nil)", n, err)
	}
	if role, _ := s.OperatorRole(ctx, "did:plc:owner"); role != "viewer" {
		t.Errorf("role after re-grant + re-seed = %q, want viewer", role)
	}
}

// captureLog redirects the standard logger for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return &buf
}

func staleGrantLines(logs string) []string {
	var out []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "relaystore.operator_bootstrap.stale_grant") {
			out = append(out, line)
		}
	}
	return out
}

// A bootstrap-seeded grant whose DID has been removed from the bootstrap list
// is reported at seed time (warn only) and left in place.
func TestSeedOperatorRoles_WarnsOnStaleBootstrapGrant(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	boot := map[string]string{"did:plc:owner": "admin", "did:plc:gone": "viewer"}
	if _, err := s.SeedOperatorRoles(ctx, boot); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	// A runtime grant (created_by is an admin DID) is not bootstrap-managed.
	if err := s.GrantOperatorRole(ctx, "did:plc:runtime", "operator", "did:plc:owner"); err != nil {
		t.Fatalf("runtime grant: %v", err)
	}

	logs := captureLog(t)
	// did:plc:gone dropped from the bootstrap list.
	if _, err := s.SeedOperatorRoles(ctx, map[string]string{"did:plc:owner": "admin"}); err != nil {
		t.Fatalf("re-seed: %v", err)
	}

	lines := staleGrantLines(logs.String())
	if len(lines) != 1 {
		t.Fatalf("stale_grant lines = %d, want 1; logs:\n%s", len(lines), logs.String())
	}
	if !strings.Contains(lines[0], "did="+loghash.ForLog("did:plc:gone")) {
		t.Errorf("stale_grant line missing hashed DID: %s", lines[0])
	}
	if strings.Contains(logs.String(), "did:plc:gone") {
		t.Errorf("raw DID leaked into logs:\n%s", logs.String())
	}

	// Warn only: nothing is revoked or modified.
	if role, _ := s.OperatorRole(ctx, "did:plc:gone"); role != "viewer" {
		t.Errorf("stale grant modified: role = %q, want viewer", role)
	}
	if role, _ := s.OperatorRole(ctx, "did:plc:runtime"); role != "operator" {
		t.Errorf("runtime grant modified: role = %q, want operator", role)
	}
	var revokes int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM operator_role_audit WHERE action = 'revoke'`).Scan(&revokes); err != nil {
		t.Fatalf("count revokes: %v", err)
	}
	if revokes != 0 {
		t.Errorf("revoke audit rows = %d, want 0", revokes)
	}
}

// An empty bootstrap list (unset spec, or one the caller could not parse) must
// not look like every bootstrap grant drifted: it is skipped entirely, the
// same as the existing empty-list no-op.
func TestSeedOperatorRoles_EmptyBootstrapNoStaleWarnings(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if _, err := s.SeedOperatorRoles(ctx, map[string]string{"did:plc:a": "admin", "did:plc:b": "viewer"}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	logs := captureLog(t)
	for _, boot := range []map[string]string{nil, {}} {
		if n, err := s.SeedOperatorRoles(ctx, boot); err != nil || n != 0 {
			t.Fatalf("empty seed = (%d,%v), want (0,nil)", n, err)
		}
	}
	if lines := staleGrantLines(logs.String()); len(lines) != 0 {
		t.Errorf("empty bootstrap produced stale_grant warnings:\n%s", strings.Join(lines, "\n"))
	}
}

func TestListOperatorRoles(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.GrantOperatorRole(ctx, "did:plc:b", "viewer", ""); err != nil {
		t.Fatalf("grant b: %v", err)
	}
	if err := s.GrantOperatorRole(ctx, "did:plc:a", "admin", "did:plc:root"); err != nil {
		t.Fatalf("grant a: %v", err)
	}
	list, err := s.ListOperatorRoles(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 || list[0].DID != "did:plc:a" || list[1].DID != "did:plc:b" {
		t.Fatalf("list = %+v, want [a,b] ordered by did", list)
	}
	if list[0].Role != "admin" || list[0].CreatedBy != "did:plc:root" {
		t.Errorf("a = %+v, want role=admin created_by=did:plc:root", list[0])
	}
}
