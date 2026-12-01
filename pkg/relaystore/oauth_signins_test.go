// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRecordOAuthSigninRoundTrip(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	now := time.Date(2026, 4, 18, 7, 47, 5, 0, time.UTC)
	in := &OAuthSignin{
		DID:       "did:plc:aaaaaaaaaaaaaaaa2vbdqhea",
		Handle:    "example.com",
		PDS:       "https://pds.example.test",
		Domain:    "example.com",
		Flow:      OAuthFlowAttestation,
		CreatedAt: now,
	}
	if err := s.RecordOAuthSignin(ctx, in); err != nil {
		t.Fatalf("RecordOAuthSignin: %v", err)
	}

	rows, err := s.ListOAuthSignins(ctx, time.Time{}, 0)
	if err != nil {
		t.Fatalf("ListOAuthSignins: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	got := rows[0]
	if got.DID != in.DID || got.Handle != in.Handle || got.PDS != in.PDS ||
		got.Domain != in.Domain || got.Flow != in.Flow {
		t.Errorf("round trip mismatch:\n  got=%+v\n  want=%+v", got, in)
	}
	if !got.CreatedAt.Equal(now) {
		t.Errorf("CreatedAt: got %v want %v", got.CreatedAt, now)
	}
	if got.ID == 0 {
		t.Error("ID should be non-zero after insert")
	}
}

func TestRecordOAuthSigninDefaultsCreatedAt(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	before := time.Now().UTC().Add(-time.Second)
	if err := s.RecordOAuthSignin(ctx, &OAuthSignin{
		DID:  "did:plc:zero",
		Flow: OAuthFlowRecovery,
	}); err != nil {
		t.Fatalf("RecordOAuthSignin: %v", err)
	}
	after := time.Now().UTC().Add(time.Second)

	rows, err := s.ListOAuthSignins(ctx, time.Time{}, 0)
	if err != nil {
		t.Fatalf("ListOAuthSignins: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].CreatedAt.Before(before) || rows[0].CreatedAt.After(after) {
		t.Errorf("CreatedAt %v not in [%v,%v]", rows[0].CreatedAt, before, after)
	}
}

func TestRecordOAuthSigninRequiresFields(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	cases := []struct {
		name string
		in   *OAuthSignin
	}{
		{"nil", nil},
		{"empty did", &OAuthSignin{Flow: OAuthFlowAttestation}},
		{"empty flow", &OAuthSignin{DID: "did:plc:x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.RecordOAuthSignin(ctx, tc.in); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestListOAuthSigninsOrderingAndLimit(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := s.RecordOAuthSignin(ctx, &OAuthSignin{
			DID:       "did:plc:user",
			Flow:      OAuthFlowAttestation,
			CreatedAt: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	all, err := s.ListOAuthSignins(ctx, time.Time{}, 0)
	if err != nil {
		t.Fatalf("ListOAuthSignins: %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("got %d rows, want 5", len(all))
	}
	for i := 0; i < len(all)-1; i++ {
		if all[i].CreatedAt.Before(all[i+1].CreatedAt) {
			t.Errorf("rows not newest-first at index %d: %v < %v",
				i, all[i].CreatedAt, all[i+1].CreatedAt)
		}
	}

	limited, err := s.ListOAuthSignins(ctx, time.Time{}, 2)
	if err != nil {
		t.Fatalf("ListOAuthSignins limit=2: %v", err)
	}
	if len(limited) != 2 {
		t.Errorf("limit=2 returned %d rows", len(limited))
	}
}

func TestListOAuthSigninsSinceFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mid := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

	for _, ts := range []time.Time{old, mid, recent} {
		if err := s.RecordOAuthSignin(ctx, &OAuthSignin{
			DID:       "did:plc:user",
			Flow:      OAuthFlowAttestation,
			CreatedAt: ts,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	rows, err := s.ListOAuthSignins(ctx, mid, 0)
	if err != nil {
		t.Fatalf("ListOAuthSignins: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("since=mid: got %d rows, want 2 (mid + recent)", len(rows))
	}
	for _, r := range rows {
		if r.CreatedAt.Before(mid) {
			t.Errorf("row %v predates since boundary %v", r.CreatedAt, mid)
		}
	}
}

func TestListOAuthSigninsCapsLimit(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	if err := s.RecordOAuthSignin(ctx, &OAuthSignin{
		DID:  "did:plc:cap",
		Flow: OAuthFlowAttestation,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	rows, err := s.ListOAuthSignins(ctx, time.Time{}, 1_000_000)
	if err != nil {
		t.Fatalf("ListOAuthSignins: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
}

func TestOAuthSigninsTableExists(t *testing.T) {
	s := testStore(t)
	var name string
	err := s.db.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name='oauth_signins'`,
	).Scan(&name)
	if err != nil {
		t.Fatalf("oauth_signins table not present after newLegacyTestStore(t, ): %v", err)
	}
	if !strings.EqualFold(name, "oauth_signins") {
		t.Fatalf("unexpected table name: %q", name)
	}
}
