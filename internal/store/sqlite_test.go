// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(":memory:")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestNewCreatesSchema(t *testing.T) {
	s := testStore(t)
	// Verify tables exist by running queries against them.
	ctx := context.Background()
	_, err := s.GetCursor(ctx)
	if err != nil {
		t.Fatalf("GetCursor on fresh DB: %v", err)
	}
}

func TestAttestationCRUD(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	att := &Attestation{
		DID:           "did:plc:test123",
		Domain:        "example.com",
		DKIMSelectors: []string{"sel1", "sel2"},
		RelayMember:   true,
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
	}

	// Insert
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatalf("UpsertAttestation: %v", err)
	}

	// Read
	got, err := s.GetAttestation(ctx, att.DID, att.Domain)
	if err != nil {
		t.Fatalf("GetAttestation: %v", err)
	}
	if got.DID != att.DID {
		t.Errorf("DID = %q, want %q", got.DID, att.DID)
	}
	if got.Domain != att.Domain {
		t.Errorf("Domain = %q, want %q", got.Domain, att.Domain)
	}
	if len(got.DKIMSelectors) != 2 || got.DKIMSelectors[0] != "sel1" {
		t.Errorf("DKIMSelectors = %v, want [sel1 sel2]", got.DKIMSelectors)
	}
	if !got.RelayMember {
		t.Error("RelayMember = false, want true")
	}

	// Update
	att.DKIMSelectors = []string{"sel3"}
	att.RelayMember = false
	if err := s.UpsertAttestation(ctx, att); err != nil {
		t.Fatalf("UpsertAttestation (update): %v", err)
	}
	got, err = s.GetAttestation(ctx, att.DID, att.Domain)
	if err != nil {
		t.Fatalf("GetAttestation after update: %v", err)
	}
	if len(got.DKIMSelectors) != 1 || got.DKIMSelectors[0] != "sel3" {
		t.Errorf("updated DKIMSelectors = %v, want [sel3]", got.DKIMSelectors)
	}
	if got.RelayMember {
		t.Error("updated RelayMember = true, want false")
	}

	// Delete
	if err := s.DeleteAttestation(ctx, att.DID, att.Domain); err != nil {
		t.Fatalf("DeleteAttestation: %v", err)
	}
	got, err = s.GetAttestation(ctx, att.DID, att.Domain)
	if err != nil {
		t.Fatalf("GetAttestation after delete: %v", err)
	}
	if got != nil {
		t.Error("expected nil after delete")
	}
}

func TestLabelCRUD(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	label := &Label{
		Src:     "did:key:zTest",
		URI:     "did:plc:test123",
		Val:     "verified-mail-operator",
		Cts:     time.Now().UTC().Format(time.RFC3339),
		Neg:     false,
		Sig:     []byte("fakesig"),
		RawCBOR: []byte("fakeraw"),
	}

	seq, err := s.InsertLabel(ctx, label)
	if err != nil {
		t.Fatalf("InsertLabel: %v", err)
	}
	if seq < 1 {
		t.Errorf("seq = %d, want >= 1", seq)
	}

	// Query by URI pattern (exact match)
	labels, _, err := s.GetLabelsByURIPatterns(ctx, []string{"did:plc:test123"}, "", 50)
	if err != nil {
		t.Fatalf("GetLabelsByURIPatterns: %v", err)
	}
	if len(labels) != 1 {
		t.Fatalf("GetLabelsByURIPatterns returned %d labels, want 1", len(labels))
	}
	if labels[0].Val != "verified-mail-operator" {
		t.Errorf("Val = %q, want %q", labels[0].Val, "verified-mail-operator")
	}

	// Query since seq
	labels, err = s.GetLabelsSince(ctx, 0, 50)
	if err != nil {
		t.Fatalf("GetLabelsSince: %v", err)
	}
	if len(labels) != 1 {
		t.Fatalf("GetLabelsSince returned %d labels, want 1", len(labels))
	}
}

func TestCursor(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Initial cursor is 0
	cursor, err := s.GetCursor(ctx)
	if err != nil {
		t.Fatalf("GetCursor: %v", err)
	}
	if cursor != 0 {
		t.Errorf("initial cursor = %d, want 0", cursor)
	}

	// Set and read back
	if err := s.SetCursor(ctx, 12345); err != nil {
		t.Fatalf("SetCursor: %v", err)
	}
	cursor, err = s.GetCursor(ctx)
	if err != nil {
		t.Fatalf("GetCursor after set: %v", err)
	}
	if cursor != 12345 {
		t.Errorf("cursor = %d, want 12345", cursor)
	}

	// Update
	if err := s.SetCursor(ctx, 99999); err != nil {
		t.Fatalf("SetCursor update: %v", err)
	}
	cursor, err = s.GetCursor(ctx)
	if err != nil {
		t.Fatalf("GetCursor after update: %v", err)
	}
	if cursor != 99999 {
		t.Errorf("cursor = %d, want 99999", cursor)
	}
}

func TestListAttestations(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for _, domain := range []string{"a.com", "b.com", "c.com"} {
		if err := s.UpsertAttestation(ctx, &Attestation{
			DID:           "did:plc:test",
			Domain:        domain,
			DKIMSelectors: []string{"default"},
			CreatedAt:     time.Now().UTC(),
		}); err != nil {
			t.Fatalf("UpsertAttestation(%s): %v", domain, err)
		}
	}

	atts, err := s.ListAttestations(ctx)
	if err != nil {
		t.Fatalf("ListAttestations: %v", err)
	}
	if len(atts) != 3 {
		t.Errorf("ListAttestations returned %d, want 3", len(atts))
	}
}

func TestGetAttestationsForDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Insert attestations for two DIDs
	for _, domain := range []string{"a.com", "b.com"} {
		if err := s.UpsertAttestation(ctx, &Attestation{
			DID:           "did:plc:target",
			Domain:        domain,
			DKIMSelectors: []string{"default"},
			CreatedAt:     time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Different DID — should NOT appear
	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:           "did:plc:other",
		Domain:        "other.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	atts, err := s.GetAttestationsForDID(ctx, "did:plc:target")
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 2 {
		t.Fatalf("got %d attestations, want 2", len(atts))
	}
	domains := map[string]bool{}
	for _, a := range atts {
		domains[a.Domain] = true
	}
	if !domains["a.com"] || !domains["b.com"] {
		t.Errorf("domains = %v, want a.com and b.com", domains)
	}

	// Empty result for unknown DID
	atts, err = s.GetAttestationsForDID(ctx, "did:plc:nobody")
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 0 {
		t.Errorf("got %d attestations for unknown DID, want 0", len(atts))
	}
}

func TestDeleteAttestationByRKey(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:           "did:plc:test",
		RKey:          "my-rkey-123",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Delete by rkey
	if err := s.DeleteAttestationByRKey(ctx, "did:plc:test", "my-rkey-123"); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetAttestation(ctx, "did:plc:test", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Error("attestation should be deleted by rkey")
	}

	// Delete by wrong rkey — should be no-op
	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:           "did:plc:test",
		RKey:          "correct-rkey",
		Domain:        "keep.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttestationByRKey(ctx, "did:plc:test", "wrong-rkey"); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetAttestation(ctx, "did:plc:test", "keep.com")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Error("attestation with different rkey should NOT be deleted")
	}
}

func TestGetLabelsByURIPatterns(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for _, uri := range []string{"did:plc:aaa", "did:plc:bbb", "did:web:ccc"} {
		if _, err := s.InsertLabel(ctx, &Label{
			Src: "did:key:zTest", URI: uri, Val: "verified-mail-operator",
			Cts: time.Now().UTC().Format(time.RFC3339), Sig: []byte("sig"), RawCBOR: []byte("raw"),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Wildcard matching did:plc:*
	labels, _, err := s.GetLabelsByURIPatterns(ctx, []string{"did:plc:*"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("did:plc:* got %d labels, want 2", len(labels))
	}

	// Full wildcard
	labels, _, err = s.GetLabelsByURIPatterns(ctx, []string{"*"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 3 {
		t.Fatalf("* got %d labels, want 3", len(labels))
	}

	// No match
	labels, _, err = s.GetLabelsByURIPatterns(ctx, []string{"did:plc:zzz*"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("zzz* got %d labels, want 0", len(labels))
	}

	// Multiple patterns in one query
	labels, _, err = s.GetLabelsByURIPatterns(ctx, []string{"did:plc:aaa", "did:web:*"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 {
		t.Fatalf("multi-pattern got %d labels, want 2", len(labels))
	}

	// Empty patterns returns nothing
	labels, _, err = s.GetLabelsByURIPatterns(ctx, []string{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("empty patterns got %d labels, want 0", len(labels))
	}
}

func TestGetLabelsByURIPatternsEscapesSQLChars(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Insert labels with special SQL LIKE characters in URIs
	for _, uri := range []string{"did:plc:100%done", "did:plc:a_b", "did:plc:normal"} {
		if _, err := s.InsertLabel(ctx, &Label{
			Src: "did:key:zTest", URI: uri, Val: "test",
			Cts: time.Now().UTC().Format(time.RFC3339), Sig: []byte("sig"), RawCBOR: []byte("raw"),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Pattern "did:plc:100%*" should only match "did:plc:100%done", not everything
	// (% is a SQL LIKE wildcard and must be escaped)
	labels, _, err := s.GetLabelsByURIPatterns(ctx, []string{"did:plc:100%*"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("100%%* got %d labels, want 1", len(labels))
	}
	if labels[0].URI != "did:plc:100%done" {
		t.Errorf("URI = %q, want did:plc:100%%done", labels[0].URI)
	}

	// Pattern "did:plc:a_b" should match exactly, not treat _ as single-char wildcard
	labels, _, err = s.GetLabelsByURIPatterns(ctx, []string{"did:plc:a_b"}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 1 {
		t.Fatalf("a_b got %d labels, want 1 (exact match)", len(labels))
	}
}

func TestRKeyStoredAndRetrieved(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:           "did:plc:test",
		RKey:          "custom-rkey",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetAttestation(ctx, "did:plc:test", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.RKey != "custom-rkey" {
		t.Errorf("RKey = %q, want %q", got.RKey, "custom-rkey")
	}

	// Upsert with new rkey for same (did, domain) — rkey should be updated
	if err := s.UpsertAttestation(ctx, &Attestation{
		DID:           "did:plc:test",
		RKey:          "updated-rkey",
		Domain:        "example.com",
		DKIMSelectors: []string{"default"},
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetAttestation(ctx, "did:plc:test", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.RKey != "updated-rkey" {
		t.Errorf("updated RKey = %q, want %q", got.RKey, "updated-rkey")
	}
}

func TestGetActiveLabelsForDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Insert a positive label
	_, err := s.InsertLabel(ctx, &Label{
		Src:     "did:key:zLabeler",
		URI:     "did:plc:member1",
		Val:     "verified-mail-operator",
		Cts:     time.Now().UTC().Format(time.RFC3339),
		Neg:     false,
		Sig:     []byte("sig1"),
		RawCBOR: []byte("raw1"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Insert a negation for the same label
	_, err = s.InsertLabel(ctx, &Label{
		Src:     "did:key:zLabeler",
		URI:     "did:plc:member1",
		Val:     "verified-mail-operator",
		Cts:     time.Now().UTC().Format(time.RFC3339),
		Neg:     true,
		Sig:     []byte("sig2"),
		RawCBOR: []byte("raw2"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Active labels should be empty — the negation cancels the positive
	labels, err := s.GetActiveLabelsForDID(ctx, "did:plc:member1")
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 0 {
		t.Errorf("got %d active labels, want 0 (negation should cancel)", len(labels))
	}
}

// --- Layer 1: reconciliation lifecycle (#896) ---

// oldShapeAttestationsDDL is the pre-reconciliation attestations schema —
// used to prove the migration adds the new columns to existing databases.
const oldShapeAttestationsDDL = `
	CREATE TABLE IF NOT EXISTS attestations (
		did            TEXT NOT NULL,
		domain         TEXT NOT NULL,
		rkey           TEXT NOT NULL DEFAULT '',
		dkim_selectors TEXT NOT NULL DEFAULT '[]',
		relay_member   INTEGER NOT NULL DEFAULT 0,
		verified       INTEGER NOT NULL DEFAULT 0,
		last_verified  TEXT NOT NULL DEFAULT '',
		created_at     TEXT NOT NULL,
		PRIMARY KEY (did, domain)
	);`

func TestMigrationAddsLifecycleColumnsAndBackfills(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.ToSlash(t.TempDir()) + "/old.db"

	// Build an old-shape DB with two rows: one verified, one not.
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, oldShapeAttestationsDDL); err != nil {
		t.Fatalf("create old schema: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO attestations (did, domain, rkey, dkim_selectors, relay_member, verified, last_verified, created_at)
		 VALUES (?, ?, '', '["default"]', 0, 1, ?, ?)`,
		"did:plc:verified", "verified.com",
		time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO attestations (did, domain, rkey, dkim_selectors, relay_member, verified, last_verified, created_at)
		 VALUES (?, ?, '', '["default"]', 0, 0, '', ?)`,
		"did:plc:pending", "pending.com", time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	// Open through the migrating Store — should add columns + backfill.
	s, err := New(dsn)
	if err != nil {
		t.Fatalf("New (migrate old DB): %v", err)
	}
	defer s.Close()

	got, err := s.GetAttestation(ctx, "did:plc:verified", "verified.com")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("verified row missing after migration")
	}
	if got.Status != "verified" {
		t.Errorf("verified row Status = %q, want verified", got.Status)
	}
	if !got.Verified {
		t.Error("verified row should keep verified=true")
	}

	pend, err := s.GetAttestation(ctx, "did:plc:pending", "pending.com")
	if err != nil {
		t.Fatal(err)
	}
	if pend == nil {
		t.Fatal("pending row missing after migration")
	}
	if pend.Status != "pending" {
		t.Errorf("pending row Status = %q, want pending", pend.Status)
	}
	if !pend.NextCheckAt.IsZero() {
		t.Errorf("pending row NextCheckAt = %v, want zero (due now)", pend.NextCheckAt)
	}
}

func TestMigrationIsIdempotent(t *testing.T) {
	dsn := "file:" + filepath.ToSlash(t.TempDir()) + "/idem.db"
	s1, err := New(dsn)
	if err != nil {
		t.Fatalf("first New: %v", err)
	}
	s1.Close()
	// Re-opening must not error on the guarded ALTER (duplicate column).
	s2, err := New(dsn)
	if err != nil {
		t.Fatalf("second New (re-migrate): %v", err)
	}
	s2.Close()
}

func TestDueAttestations(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Due-now: next_check_at = '' (default after upsert)
	mustUpsert(t, s, &Attestation{DID: "did:plc:a", Domain: "duenow.com", DKIMSelectors: []string{"d"}, CreatedAt: now})

	// Due-past
	pastAtt := &Attestation{DID: "did:plc:b", Domain: "duepast.com", DKIMSelectors: []string{"d"}, CreatedAt: now}
	mustUpsert(t, s, pastAtt)
	if err := s.UpdateVerificationState(ctx, "did:plc:b", "duepast.com", VerificationState{
		Status: "failed", FailureKind: "transient", AttemptCount: 1, NextCheckAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Future — must be excluded
	futAtt := &Attestation{DID: "did:plc:c", Domain: "future.com", DKIMSelectors: []string{"d"}, CreatedAt: now}
	mustUpsert(t, s, futAtt)
	if err := s.UpdateVerificationState(ctx, "did:plc:c", "future.com", VerificationState{
		Status: "verified", AttemptCount: 0, NextCheckAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	due, err := s.DueAttestations(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	domains := map[string]bool{}
	for _, a := range due {
		domains[a.Domain] = true
	}
	if !domains["duenow.com"] || !domains["duepast.com"] {
		t.Errorf("due domains = %v, want duenow.com + duepast.com", domains)
	}
	if domains["future.com"] {
		t.Error("future.com (next_check_at in future) must NOT be due")
	}
}

func TestUpdateVerificationStateRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	mustUpsert(t, s, &Attestation{DID: "did:plc:x", Domain: "rt.com", DKIMSelectors: []string{"d"}, CreatedAt: now})

	// Transient failure: verified stays false, last_verified stays zero.
	if err := s.UpdateVerificationState(ctx, "did:plc:x", "rt.com", VerificationState{
		Status: "failed", FailureKind: "transient", LastError: "DKIM: no record",
		AttemptCount: 3, NextCheckAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetAttestation(ctx, "did:plc:x", "rt.com")
	if got.Status != "failed" || got.FailureKind != "transient" {
		t.Errorf("status/kind = %q/%q, want failed/transient", got.Status, got.FailureKind)
	}
	if got.LastError != "DKIM: no record" {
		t.Errorf("last_error = %q", got.LastError)
	}
	if got.AttemptCount != 3 {
		t.Errorf("attempt_count = %d, want 3", got.AttemptCount)
	}
	if got.Verified {
		t.Error("verified must be false on transient failure")
	}
	if !got.LastVerified.IsZero() {
		t.Error("last_verified must stay zero when not verified")
	}
	if !got.NextCheckAt.Equal(now.Add(2 * time.Minute)) {
		t.Errorf("next_check_at = %v, want %v", got.NextCheckAt, now.Add(2*time.Minute))
	}

	// Now verified: verified=true, last_verified set, attempt_count reset.
	if err := s.UpdateVerificationState(ctx, "did:plc:x", "rt.com", VerificationState{
		Status: "verified", AttemptCount: 0, NextCheckAt: now.Add(6 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAttestation(ctx, "did:plc:x", "rt.com")
	if got.Status != "verified" {
		t.Errorf("status = %q, want verified", got.Status)
	}
	if !got.Verified {
		t.Error("verified must be true when status=verified")
	}
	if got.LastVerified.IsZero() {
		t.Error("last_verified must be set when status=verified")
	}
	if got.FailureKind != "" {
		t.Errorf("failure_kind = %q, want empty on success", got.FailureKind)
	}
}

func TestUpsertPreservesLifecycleFields(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	att := &Attestation{
		DID: "did:plc:p", Domain: "preserve.com", DKIMSelectors: []string{"d"},
		Status: "verified", FailureKind: "", AttemptCount: 2,
		NextCheckAt: now.Add(time.Hour), LastError: "prev error",
		Verified: true, LastVerified: now, CreatedAt: now,
	}
	mustUpsert(t, s, att)

	got, err := s.GetAttestation(ctx, "did:plc:p", "preserve.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "verified" || got.AttemptCount != 2 || got.LastError != "prev error" {
		t.Errorf("lifecycle fields not preserved on upsert: %+v", got)
	}
	if !got.NextCheckAt.Equal(now.Add(time.Hour)) {
		t.Errorf("next_check_at = %v, want %v", got.NextCheckAt, now.Add(time.Hour))
	}
}

func mustUpsert(t *testing.T, s *Store, a *Attestation) {
	t.Helper()
	if err := s.UpsertAttestation(context.Background(), a); err != nil {
		t.Fatalf("UpsertAttestation(%s): %v", a.Domain, err)
	}
}

func TestCountAttestationsByStatus(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	// Empty table: no statuses present.
	counts, err := s.CountAttestationsByStatus(ctx)
	if err != nil {
		t.Fatalf("CountAttestationsByStatus (empty): %v", err)
	}
	if len(counts) != 0 {
		t.Fatalf("empty table counts = %v, want empty", counts)
	}

	mustUpsert(t, s, &Attestation{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Domain: "a.example", RKey: "a.example", Status: "pending"})
	mustUpsert(t, s, &Attestation{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Domain: "b.example", RKey: "b.example", Status: "pending"})
	mustUpsert(t, s, &Attestation{DID: "did:plc:cccccccccccccccccccccccc", Domain: "c.example", RKey: "c.example", Status: "verified"})
	mustUpsert(t, s, &Attestation{DID: "did:plc:dddddddddddddddddddddddd", Domain: "d.example", RKey: "d.example", Status: "failed"})

	counts, err = s.CountAttestationsByStatus(ctx)
	if err != nil {
		t.Fatalf("CountAttestationsByStatus: %v", err)
	}
	if counts["pending"] != 2 {
		t.Errorf("pending = %d, want 2", counts["pending"])
	}
	if counts["verified"] != 1 {
		t.Errorf("verified = %d, want 1", counts["verified"])
	}
	if counts["failed"] != 1 {
		t.Errorf("failed = %d, want 1", counts["failed"])
	}
}
