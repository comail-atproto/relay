// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestInsertSentinelOverrideSupersedesPrior — supersede invariant: a
// new override row marks the prior active row as superseded inside
// the same transaction. Verifies the active-row shape consumed by
// Sentinel rule evaluation.
func TestInsertSentinelOverrideSupersedesPrior(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:override-test-aaaaaa"
	insertTestMemberWithDomain(t, s, did, "alpha.example")

	now := time.Now().UTC().Truncate(time.Second)

	firstID, err := s.InsertSentinelOverride(ctx, &SentinelOverride{
		MemberDID: did, OverrideType: SentinelOverrideThresholdMult, ThresholdMult: 2.0,
	}, "soft launch", "scott", now)
	if err != nil {
		t.Fatalf("InsertSentinelOverride first: %v", err)
	}
	if firstID <= 0 {
		t.Fatalf("first ID = %d, want > 0", firstID)
	}

	later := now.Add(time.Minute)
	secondID, err := s.InsertSentinelOverride(ctx, &SentinelOverride{
		MemberDID: did, OverrideType: SentinelOverrideAllowlist, ThresholdMult: 1.0,
	}, "vendor confirmed legitimate", "scott", later)
	if err != nil {
		t.Fatalf("InsertSentinelOverride second: %v", err)
	}
	if secondID == firstID {
		t.Fatalf("second ID = first ID = %d", secondID)
	}

	active, err := s.GetActiveSentinelOverrides(ctx, did, later.Add(time.Second))
	if err != nil {
		t.Fatalf("GetActiveSentinelOverrides: %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("active overrides = %d, want 1", len(active))
	}
	if active[0].ID != secondID {
		t.Errorf("active.ID = %d, want %d (the latest)", active[0].ID, secondID)
	}
	if active[0].OverrideType != SentinelOverrideAllowlist {
		t.Errorf("active.OverrideType = %q, want allowlist", active[0].OverrideType)
	}

	// The first row should now appear in the by-type count as inactive
	// (i.e. not counted).
	counts, err := s.CountActiveSentinelOverridesByType(ctx, later.Add(time.Second))
	if err != nil {
		t.Fatalf("CountActiveSentinelOverridesByType: %v", err)
	}
	if counts[SentinelOverrideAllowlist] != 1 {
		t.Errorf("allowlist count = %d, want 1; full map = %v", counts[SentinelOverrideAllowlist], counts)
	}
	if counts[SentinelOverrideThresholdMult] != 0 {
		t.Errorf("threshold_mult count = %d, want 0 (superseded); full map = %v", counts[SentinelOverrideThresholdMult], counts)
	}
}

func TestInsertSentinelOverrideValidation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	cases := []struct {
		name     string
		o        *SentinelOverride
		reason   string
		createBy string
	}{
		{"nil", nil, "r", "by"},
		{"empty did", &SentinelOverride{OverrideType: "allowlist"}, "r", "by"},
		{"empty type", &SentinelOverride{MemberDID: "did:plc:x"}, "r", "by"},
		{"empty created_by", &SentinelOverride{MemberDID: "did:plc:x", OverrideType: "allowlist"}, "r", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.InsertSentinelOverride(ctx, tc.o, tc.reason, tc.createBy, now)
			if err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

// TestAckSentinelAlertIdempotent — repeated ack returns Created=false
// and does NOT overwrite the original acker's identity / timestamp.
func TestAckSentinelAlertIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:ack-test-aaaaaaaaaa"
	insertTestMemberWithDomain(t, s, did, "ack.example")

	now := time.Now().UTC().Truncate(time.Second)
	id, err := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "bounce_surge",
		Summary: "test", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("InsertSentinelAlert: %v", err)
	}

	first, err := s.AckSentinelAlert(ctx, id, "scott", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("AckSentinelAlert first: %v", err)
	}
	if !first.Created {
		t.Error("first ack: Created=false, want true")
	}
	if !first.Alert.Acknowledged {
		t.Error("first ack: row not marked acknowledged")
	}
	if first.Alert.AcknowledgedBy != "scott" {
		t.Errorf("AcknowledgedBy = %q, want scott", first.Alert.AcknowledgedBy)
	}
	firstAckAt := first.Alert.AcknowledgedAt
	if firstAckAt.IsZero() {
		t.Error("AcknowledgedAt is zero")
	}

	// Second ack — different operator, later timestamp. Must NOT
	// overwrite either.
	second, err := s.AckSentinelAlert(ctx, id, "someone-else", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("AckSentinelAlert second: %v", err)
	}
	if second.Created {
		t.Error("second ack: Created=true, want false (idempotent)")
	}
	if second.Alert.AcknowledgedBy != "scott" {
		t.Errorf("AcknowledgedBy mutated: got %q, want scott (first acker preserved)", second.Alert.AcknowledgedBy)
	}
	if !second.Alert.AcknowledgedAt.Equal(firstAckAt) {
		t.Errorf("AcknowledgedAt mutated: got %v, want %v", second.Alert.AcknowledgedAt, firstAckAt)
	}
}

func TestAckSentinelAlertNotFound(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	_, err := s.AckSentinelAlert(ctx, 99999, "scott", time.Now().UTC())
	if !errors.Is(err, ErrSentinelAlertNotFound) {
		t.Errorf("err = %v, want ErrSentinelAlertNotFound", err)
	}
}

func TestAckSentinelAlertValidation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := s.AckSentinelAlert(ctx, 0, "scott", now); err == nil {
		t.Error("expected error for id=0")
	}
	if _, err := s.AckSentinelAlert(ctx, 1, "", now); err == nil {
		t.Error("expected error for empty acked_by")
	}
}

func TestListSentinelAlertsFilterSince(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:since-test-aaaaaaaaaa"
	insertTestMemberWithDomain(t, s, did, "since.example")

	t0 := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	old, err := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "bounce_surge",
		Summary: "old", CreatedAt: t0,
	})
	if err != nil {
		t.Fatalf("insert old: %v", err)
	}
	recent, err := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: did, AlertTier: "red", RuleName: "content_duplication",
		Summary: "recent", CreatedAt: time.Now().UTC().Truncate(time.Second),
	})
	if err != nil {
		t.Fatalf("insert recent: %v", err)
	}
	_ = old

	cutoff := time.Now().UTC().Add(-30 * time.Minute)
	rows, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Since: cutoff})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1 (since filter); rows=%+v", len(rows), rows)
	}
	if rows[0].ID != recent {
		t.Errorf("row.ID = %d, want %d", rows[0].ID, recent)
	}
}

// TestListSentinelAlerts_Keyset pins the #1316 keyset cursor: walking
// (created_at DESC, id DESC) returns strictly-older rows with no dup/skip.
func TestListSentinelAlerts_Keyset(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:keyset-test-bbbbbbbb"
	insertTestMemberWithDomain(t, s, did, "ks.example")
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	var ids []int64
	for i := 0; i < 5; i++ {
		id, err := s.InsertSentinelAlert(ctx, &SentinelAlert{
			MemberDID: did, AlertTier: "yellow", RuleName: "r",
			Summary: "a", CreatedAt: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	// Page 1 (newest first): ids[4], ids[3].
	p1, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(p1) != 2 || p1[0].ID != ids[4] || p1[1].ID != ids[3] {
		t.Fatalf("page1 = %v, want [%d %d]", alertIDs(p1), ids[4], ids[3])
	}
	// Page 2 via cursor: strictly older → ids[2], ids[1].
	last := p1[len(p1)-1]
	p2, _ := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Limit: 2, HasCursor: true, CursorTime: last.CreatedAt, CursorID: last.ID})
	if len(p2) != 2 || p2[0].ID != ids[2] || p2[1].ID != ids[1] {
		t.Fatalf("page2 = %v, want [%d %d]", alertIDs(p2), ids[2], ids[1])
	}
	// Page 3: oldest only.
	last = p2[len(p2)-1]
	p3, _ := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Limit: 2, HasCursor: true, CursorTime: last.CreatedAt, CursorID: last.ID})
	if len(p3) != 1 || p3[0].ID != ids[0] {
		t.Fatalf("page3 = %v, want [%d]", alertIDs(p3), ids[0])
	}
}

func alertIDs(a []SentinelAlert) []int64 {
	out := make([]int64, len(a))
	for i, x := range a {
		out[i] = x.ID
	}
	return out
}

func TestListSentinelAlertsFilterStatusAcked(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:status-test-aaaaaaaaa"
	insertTestMemberWithDomain(t, s, did, "status.example")

	now := time.Now().UTC().Truncate(time.Second)
	a, _ := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "r1", Summary: "active", CreatedAt: now,
	})
	b, _ := s.InsertSentinelAlert(ctx, &SentinelAlert{
		MemberDID: did, AlertTier: "yellow", RuleName: "r2", Summary: "to be acked", CreatedAt: now,
	})
	if _, err := s.AckSentinelAlert(ctx, b, "scott", now.Add(time.Second)); err != nil {
		t.Fatalf("AckSentinelAlert: %v", err)
	}

	acked, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Status: SentinelAlertStatusAcked})
	if err != nil {
		t.Fatalf("ListSentinelAlerts(acked): %v", err)
	}
	if len(acked) != 1 || acked[0].ID != b {
		t.Errorf("acked rows = %+v, want only id=%d", acked, b)
	}

	active, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{Status: SentinelAlertStatusActive})
	if err != nil {
		t.Fatalf("ListSentinelAlerts(active): %v", err)
	}
	if len(active) != 1 || active[0].ID != a {
		t.Errorf("active rows = %+v, want only id=%d", active, a)
	}
}
