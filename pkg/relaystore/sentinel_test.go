// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSentinelProfileNotFound(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if _, err := s.GetSentinelProfile(ctx, "did:plc:never-seen-this-one"); !errors.Is(err, ErrSentinelProfileNotFound) {
		t.Fatalf("expected ErrSentinelProfileNotFound, got %v", err)
	}
}

func TestRecordSentinelSubmissionCreatesProfile(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-aaaaaaaaa"
	insertTestMemberWithDomain(t, s, did, "alpha.example")

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.RecordSentinelSubmission(ctx, did, 3, "fpA", now); err != nil {
		t.Fatalf("RecordSentinelSubmission: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 3 {
		t.Errorf("WindowSends = %d, want 3", p.WindowSends)
	}
	if p.WindowTotalFingerprints != 1 {
		t.Errorf("WindowTotalFingerprints = %d, want 1", p.WindowTotalFingerprints)
	}
	if p.WindowUniqueFingerprints != 1 {
		t.Errorf("WindowUniqueFingerprints = %d, want 1", p.WindowUniqueFingerprints)
	}
	if p.Tier != sentinelTierGreen {
		t.Errorf("Tier = %q, want green", p.Tier)
	}
	if p.CompletedWindows != 0 {
		t.Errorf("CompletedWindows = %d, want 0", p.CompletedWindows)
	}
}

func TestRecordSentinelSubmissionDuplicateFingerprint(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-bbbbbbbbb"
	insertTestMemberWithDomain(t, s, did, "beta.example")

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if err := s.RecordSentinelSubmission(ctx, did, 1, "same-fp", now); err != nil {
			t.Fatalf("RecordSentinelSubmission %d: %v", i, err)
		}
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 5 {
		t.Errorf("WindowSends = %d, want 5", p.WindowSends)
	}
	if p.WindowTotalFingerprints != 5 {
		t.Errorf("WindowTotalFingerprints = %d, want 5", p.WindowTotalFingerprints)
	}
	if p.WindowUniqueFingerprints != 1 {
		t.Errorf("WindowUniqueFingerprints = %d, want 1 (dedup'd)", p.WindowUniqueFingerprints)
	}
}

func TestRecordSentinelBounce(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-ccccccccc"
	insertTestMemberWithDomain(t, s, did, "gamma.example")

	now := time.Now().UTC()
	if err := s.RecordSentinelSubmission(ctx, did, 1, "fp1", now); err != nil {
		t.Fatalf("RecordSentinelSubmission: %v", err)
	}
	if err := s.RecordSentinelBounce(ctx, did, "recipient-hash-1", now); err != nil {
		t.Fatalf("RecordSentinelBounce: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowBounces != 1 {
		t.Errorf("WindowBounces = %d, want 1", p.WindowBounces)
	}
}

func TestRecordSentinelComplaint(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-ddddddddd"
	insertTestMemberWithDomain(t, s, did, "delta.example")

	now := time.Now().UTC()
	if err := s.RecordSentinelComplaint(ctx, did, now); err != nil {
		t.Fatalf("RecordSentinelComplaint: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowComplaints != 1 {
		t.Errorf("WindowComplaints = %d, want 1", p.WindowComplaints)
	}
}

func TestRecordSentinelSubmissionCarriesBypassesWithSends(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-bypassb1"
	insertTestMemberWithDomain(t, s, did, "bypass.example")

	now := time.Now().UTC().Truncate(time.Second)
	// Reject any write that would let a snapshot see a bypass without its send.
	if _, err := s.db.ExecContext(ctx, `
		CREATE TEMP TRIGGER check_bypass_counts AFTER UPDATE ON sentinel_profiles
		WHEN NEW.window_suppression_bypasses - OLD.window_suppression_bypasses >
		     MAX(0, NEW.window_sends - OLD.window_sends)
		BEGIN
			SELECT RAISE(ABORT, 'bypass without matching send');
		END`); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmissionWithBypasses(ctx, did, 2, 1, "", now); err != nil {
		t.Fatalf("record submission with bypass: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSuppressionBypasses != 1 || p.WindowSends != 2 {
		t.Fatalf("window has %d bypasses and %d sends, want 1 and 2", p.WindowSuppressionBypasses, p.WindowSends)
	}

	// A bypass recorded after the engine's snapshot carries into the next
	// window; rotation subtracts only the observed count.
	if err := s.RecordSentinelSubmissionWithBypasses(ctx, did, 1, 1, "", now); err != nil {
		t.Fatalf("record late submission with bypass: %v", err)
	}
	newStart := now.Add(time.Hour)
	if err := s.RotateSentinelWindow(ctx, RotatedSentinelWindow{
		MemberDID:                   did,
		NewWindowStart:              newStart,
		CompletedWindows:            1,
		UpdatedAt:                   newStart,
		ObservedSends:               p.WindowSends,
		ObservedSuppressionBypasses: p.WindowSuppressionBypasses,
	}); err != nil {
		t.Fatalf("RotateSentinelWindow: %v", err)
	}
	p, err = s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile after rotate: %v", err)
	}
	if p.WindowSuppressionBypasses != 1 || p.WindowSends != 1 {
		t.Errorf("rotated window has %d bypasses and %d sends, want 1 and 1", p.WindowSuppressionBypasses, p.WindowSends)
	}
}

func TestRotateSentinelWindowResetsCountersAndFingerprints(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-eeeeeeeee"
	insertTestMemberWithDomain(t, s, did, "epsilon.example")

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.RecordSentinelSubmission(ctx, did, 10, "fp-x", now); err != nil {
		t.Fatalf("submission 1: %v", err)
	}
	if err := s.RecordSentinelSubmission(ctx, did, 5, "fp-y", now); err != nil {
		t.Fatalf("submission 2: %v", err)
	}
	if err := s.RecordSentinelBounce(ctx, did, "rh-1", now); err != nil {
		t.Fatalf("bounce: %v", err)
	}

	newStart := now.Add(time.Hour)
	if err := s.RotateSentinelWindow(ctx, RotatedSentinelWindow{
		MemberDID:        did,
		EMAHourlyVolume:  15.0,
		EMABounceRate:    0.067,
		NewWindowStart:   newStart,
		CompletedWindows: 1,
		UpdatedAt:        newStart,
		ObservedSends:    15,
		ObservedBounces:  1,
	}); err != nil {
		t.Fatalf("RotateSentinelWindow: %v", err)
	}

	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 0 || p.WindowBounces != 0 || p.WindowComplaints != 0 {
		t.Errorf("counters not reset: sends=%d bounces=%d complaints=%d",
			p.WindowSends, p.WindowBounces, p.WindowComplaints)
	}
	if p.WindowUniqueFingerprints != 0 || p.WindowTotalFingerprints != 0 {
		t.Errorf("fingerprint counters not reset: unique=%d total=%d",
			p.WindowUniqueFingerprints, p.WindowTotalFingerprints)
	}
	if p.CompletedWindows != 1 {
		t.Errorf("CompletedWindows = %d, want 1", p.CompletedWindows)
	}
	if p.EMAHourlyVolume != 15.0 {
		t.Errorf("EMAHourlyVolume = %f, want 15.0", p.EMAHourlyVolume)
	}
	if !p.WindowStart.Equal(newStart) {
		t.Errorf("WindowStart = %v, want %v", p.WindowStart, newStart)
	}

	var fpCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sentinel_window_fingerprints WHERE member_did = ?`, did).Scan(&fpCount); err != nil {
		t.Fatalf("fingerprint count query: %v", err)
	}
	if fpCount != 0 {
		t.Errorf("sentinel_window_fingerprints rows = %d, want 0 after rotation", fpCount)
	}
}

// TestRotateSentinelWindowKeepsEventsAfterSnapshot is the store-level
// contract for delta rotation: rotation subtracts the
// counts the engine observed, so hook increments recorded between that
// read and the rotation write survive into the new window.
func TestRotateSentinelWindowKeepsEventsAfterSnapshot(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-rotdelta1"
	insertTestMemberWithDomain(t, s, did, "rotdelta.example")

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.RecordSentinelSubmission(ctx, did, 10, "fp-a", now); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.RecordSentinelBounce(ctx, did, "rh-a", now); err != nil {
		t.Fatalf("bounce: %v", err)
	}
	if err := s.RecordSentinelComplaint(ctx, did, now); err != nil {
		t.Fatalf("complaint: %v", err)
	}
	snap, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	// Events recorded after the snapshot, before the rotation write.
	if err := s.RecordSentinelSubmission(ctx, did, 4, "fp-b", now); err != nil {
		t.Fatalf("late submission: %v", err)
	}
	if err := s.RecordSentinelBounce(ctx, did, "rh-b", now); err != nil {
		t.Fatalf("late bounce: %v", err)
	}
	if err := s.RecordSentinelComplaint(ctx, did, now); err != nil {
		t.Fatalf("late complaint: %v", err)
	}

	newStart := now.Add(time.Hour)
	if err := s.RotateSentinelWindow(ctx, RotatedSentinelWindow{
		MemberDID:          did,
		NewWindowStart:     newStart,
		CompletedWindows:   1,
		UpdatedAt:          newStart,
		ObservedSends:      snap.WindowSends,
		ObservedBounces:    snap.WindowBounces,
		ObservedComplaints: snap.WindowComplaints,
	}); err != nil {
		t.Fatalf("RotateSentinelWindow: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 4 || p.WindowBounces != 1 || p.WindowComplaints != 1 {
		t.Errorf("post-rotation counters = sends %d bounces %d complaints %d, want 4/1/1",
			p.WindowSends, p.WindowBounces, p.WindowComplaints)
	}
}

// A stale or doubled snapshot must never drive a counter negative.
func TestRotateSentinelWindowClampsAtZero(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	did := "did:plc:sentinel-test-rotclamp1"
	insertTestMemberWithDomain(t, s, did, "rotclamp.example")

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.RecordSentinelSubmission(ctx, did, 2, "", now); err != nil {
		t.Fatalf("submission: %v", err)
	}
	if err := s.RotateSentinelWindow(ctx, RotatedSentinelWindow{
		MemberDID:          did,
		NewWindowStart:     now.Add(time.Hour),
		UpdatedAt:          now.Add(time.Hour),
		ObservedSends:      5,
		ObservedBounces:    3,
		ObservedComplaints: 1,
	}); err != nil {
		t.Fatalf("RotateSentinelWindow: %v", err)
	}
	p, err := s.GetSentinelProfile(ctx, did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if p.WindowSends != 0 || p.WindowBounces != 0 || p.WindowComplaints != 0 {
		t.Errorf("counters = sends %d bounces %d complaints %d, want 0/0/0",
			p.WindowSends, p.WindowBounces, p.WindowComplaints)
	}
}

func TestListSentinelProfilesOrdered(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	dids := []string{
		"did:plc:sentinel-test-list-a-1234567",
		"did:plc:sentinel-test-list-b-1234567",
		"did:plc:sentinel-test-list-c-1234567",
	}
	for i, did := range dids {
		insertTestMemberWithDomain(t, s, did, "list"+string(rune('a'+i))+".example")
		// stagger window_start so ordering is deterministic
		ts := time.Now().UTC().Add(-time.Duration(len(dids)-i) * time.Minute)
		if err := s.RecordSentinelSubmission(ctx, did, 1, "fp", ts); err != nil {
			t.Fatalf("RecordSentinelSubmission %s: %v", did, err)
		}
	}
	profiles, err := s.ListSentinelProfiles(ctx)
	if err != nil {
		t.Fatalf("ListSentinelProfiles: %v", err)
	}
	if len(profiles) != len(dids) {
		t.Fatalf("got %d profiles, want %d", len(profiles), len(dids))
	}
	for i := 1; i < len(profiles); i++ {
		if profiles[i].WindowStart.Before(profiles[i-1].WindowStart) {
			t.Errorf("profile %d window_start %v before %d's %v — not ordered ASC",
				i, profiles[i].WindowStart, i-1, profiles[i-1].WindowStart)
		}
	}
}
