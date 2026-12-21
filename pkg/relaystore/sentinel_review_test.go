// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

func seedSentinelReview(t *testing.T, s *Store, rule string) int64 {
	t.Helper()
	now := time.Now().UTC()
	id, err := s.InsertSentinelAlert(t.Context(), &SentinelAlert{MemberDID: "did:plc:review", RuleName: rule, AlertTier: "red", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seedSentinelHold(ctx context.Context, s *Store, did, reason string) error {
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		return err
	}
	return s.SetMemberMailHold(ctx, did, MailHoldSentinel, reason)
}

func TestReviewSentinelFalsePositive(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	if err := seedSentinelHold(ctx, s, "did:plc:review", "sentinel:red:volume_spike"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.RecordSentinelSubmission(ctx, "did:plc:review", 1, "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSentinelTier(ctx, "did:plc:review", "red", 0, now); err != nil {
		t.Fatal(err)
	}
	id := seedSentinelReview(t, s, "volume_spike")
	result, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", id, "operator", "approved forum campaign", now)
	if err != nil || !result.Changed || !result.Reactivated || result.Tier != "green" {
		t.Fatalf("review = %+v, %v", result, err)
	}
	count, err := s.CountSentinelAnomalies(ctx, "did:plc:review", now.Add(-time.Hour))
	if err != nil || count != 0 {
		t.Fatalf("confirmed false alert still affects endorsement: %d, %v", count, err)
	}
	again, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", id, "operator", "approved forum campaign", now)
	if err != nil || again.Changed {
		t.Fatalf("replay = %+v, %v", again, err)
	}
	alerts, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{MemberDID: "did:plc:review"})
	if err != nil || len(alerts) != 1 || alerts[0].ResolvedAt.IsZero() || alerts[0].DeliveryStatus != SentinelDeliveryReviewed {
		t.Fatalf("history lost: %+v, %v", alerts, err)
	}
	audit, err := s.ListOperatorActions(ctx, 10)
	if err != nil || len(audit) != 1 {
		t.Fatalf("review audit = %+v, %v", audit, err)
	}
	seedSentinelReview(t, s, "volume_spike")
	count, err = s.CountSentinelAnomalies(ctx, "did:plc:review", now.Add(-time.Hour))
	if err != nil || count != 1 {
		t.Fatalf("new evidence was cleared: %d, %v", count, err)
	}
}

func TestReviewSentinelFalsePositiveIgnoresActiveBypassAlert(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:review"
	now := time.Now().UTC()
	if err := seedSentinelHold(ctx, s, did, "sentinel:red:volume_spike"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmission(ctx, did, 1, "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSentinelTier(ctx, did, "red", 0, now); err != nil {
		t.Fatal(err)
	}
	volume := seedSentinelReview(t, s, "volume_spike")
	bypass := seedSentinelReview(t, s, SentinelRuleTransactionalBypass)
	result, err := s.ReviewSentinelFalsePositive(ctx, did, volume, "operator", "approved campaign", now)
	if err != nil || !result.Changed || !result.Reactivated || result.Tier != "green" {
		t.Fatalf("review = %+v, %v, want green tier and reactivation", result, err)
	}
	alerts, err := s.ListSentinelAlerts(ctx, SentinelAlertFilter{MemberDID: did, Status: SentinelAlertStatusActive})
	if err != nil || len(alerts) != 1 || alerts[0].ID != bypass {
		t.Fatalf("active alerts = %+v, %v, want only the bypass alert", alerts, err)
	}
}

func TestReviewSentinelBypassAlertPreservesSenderTier(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:review"
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSentinelSubmission(ctx, did, 1, "", now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSentinelTier(ctx, did, "yellow", 1, now); err != nil {
		t.Fatal(err)
	}
	bypass := seedSentinelReview(t, s, SentinelRuleTransactionalBypass)
	result, err := s.ReviewSentinelFalsePositive(ctx, did, bypass, "operator", "expected bypasses", now.Add(time.Hour))
	if err != nil || !result.Changed || result.Reactivated || result.Tier != "yellow" {
		t.Fatalf("review = %+v, %v, want review with unchanged yellow tier", result, err)
	}
	profile, err := s.GetSentinelProfile(ctx, did)
	if err != nil || profile.Tier != "yellow" || profile.CleanWindows != 1 || !profile.TierChangedAt.Equal(now) {
		t.Fatalf("profile = %+v, %v, want yellow tier with one clean window", profile, err)
	}
}

func TestReviewSentinelFalsePositivePreservesOtherBlocks(t *testing.T) {
	const did = "did:plc:review"
	for _, other := range []string{"bounce_surge", "operator hold", "bounce rate too high"} {
		t.Run(other, func(t *testing.T) {
			s := testStore(t)
			ctx := t.Context()
			reason := "sentinel:red:volume_spike"
			if err := seedSentinelHold(ctx, s, did, reason); err != nil {
				t.Fatal(err)
			}
			id := seedSentinelReview(t, s, "volume_spike")
			switch other {
			case "bounce_surge":
				seedSentinelReview(t, s, other)
			case "operator hold":
				reason = other
				if err := s.UpdateMemberStatus(ctx, did, StatusSuspended, reason); err != nil {
					t.Fatal(err)
				}
			default:
				reason = other
				if err := s.SetMemberMailHold(ctx, did, MailHoldBounce, reason); err != nil {
					t.Fatal(err)
				}
			}
			result, err := s.ReviewSentinelFalsePositive(ctx, did, id, "operator", "approved campaign", time.Now())
			if err != nil || !result.Changed || result.Reactivated {
				t.Fatalf("review = %+v, %v", result, err)
			}
			m, err := s.GetMemberPolicyContext(ctx, did, "")
			if err != nil || m.Status != StatusSuspended || m.SuspendReason != reason {
				t.Fatalf("remaining policy = %+v, %v", m, err)
			}
			if other != "bounce_surge" {
				if _, reason, err := s.ReleaseSentinelMailHold(ctx, did); err != nil || reason != "" {
					t.Fatalf("review left a Sentinel hold: %q, %v", reason, err)
				}
			}
		})
	}
}

func TestReviewSentinelFalsePositiveAfterAnotherReviewedRule(t *testing.T) {
	for _, firstRule := range []string{"volume_spike", "off_hours_burst"} {
		t.Run(firstRule, func(t *testing.T) {
			s := testStore(t)
			ctx := t.Context()
			if err := seedSentinelHold(ctx, s, "did:plc:review", "sentinel:red:volume_spike"); err != nil {
				t.Fatal(err)
			}
			if err := s.RecordSentinelSubmission(ctx, "did:plc:review", 1, "", time.Now()); err != nil {
				t.Fatal(err)
			}
			volume := seedSentinelReview(t, s, "volume_spike")
			offHours := seedSentinelReview(t, s, "off_hours_burst")
			first, last := volume, offHours
			if firstRule == "off_hours_burst" {
				first, last = offHours, volume
			}
			if _, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", first, "operator", "approved campaign", time.Now()); err != nil {
				t.Fatal(err)
			}
			result, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", last, "operator", "approved campaign", time.Now())
			if err != nil || !result.Reactivated || result.Tier != "green" {
				t.Fatalf("last review did not release the reviewed rule's hold: %+v, %v", result, err)
			}
		})
	}
}

func TestReplayedSentinelReviewPreservesLaterSuspension(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	if err := s.InsertMember(ctx, &Member{DID: "did:plc:review", Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	id := seedSentinelReview(t, s, "volume_spike")
	if _, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", id, "operator", "approved campaign", time.Now()); err != nil {
		t.Fatal(err)
	}
	seedSentinelReview(t, s, "volume_spike")
	if err := s.SetMemberMailHold(ctx, "did:plc:review", MailHoldSentinel, "sentinel:red:volume_spike"); err != nil {
		t.Fatal(err)
	}
	result, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", id, "operator", "retry old review", time.Now())
	if err != nil || result.Changed || result.Reactivated {
		t.Fatalf("old review affected new evidence: %+v, %v", result, err)
	}
	member, err := s.GetMember(ctx, "did:plc:review")
	if err != nil || member.Status != StatusSuspended {
		t.Fatalf("later suspension was cleared: %+v, %v", member, err)
	}
}

func TestUnrelatedSentinelReviewPreservesResolvedGenuineSuspension(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did = "did:plc:review"
	const reason = "sentinel:red:volume_spike"
	if err := seedSentinelHold(ctx, s, did, reason); err != nil {
		t.Fatal(err)
	}
	falsePositive := seedSentinelReview(t, s, "volume_spike")
	first, err := s.ReviewSentinelFalsePositive(ctx, did, falsePositive, "operator", "approved campaign", time.Now())
	if err != nil || !first.Reactivated {
		t.Fatalf("initial false-positive recovery = %+v, %v", first, err)
	}
	genuine := seedSentinelReview(t, s, "volume_spike")
	if err := s.SetMemberMailHold(ctx, did, MailHoldSentinel, reason); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ResolveSentinelAlertsForMember(ctx, did, "volume_spike", time.Now()); err != nil || n != 1 {
		t.Fatalf("resolve genuine alert = %d, %v", n, err)
	}
	unrelated, err := s.InsertSentinelAlert(ctx, &SentinelAlert{MemberDID: did, RuleName: "off_hours_burst", AlertTier: "yellow", CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ReviewSentinelFalsePositive(ctx, did, unrelated, "operator", "unrelated false positive", time.Now())
	if err != nil || !result.Changed || result.Reactivated {
		t.Fatalf("unrelated review cleared genuine suspension: %+v, %v", result, err)
	}
	member, err := s.GetMember(ctx, did)
	if err != nil || member.Status != StatusSuspended || member.SuspendReason != reason {
		t.Fatalf("genuine suspension changed: %+v, %v", member, err)
	}
	if reviewed, err := s.SentinelAlertReviewed(ctx, genuine); err != nil || reviewed {
		t.Fatalf("genuine alert was reviewed: %v, %v", reviewed, err)
	}
}

func TestReviewSentinelFalsePositiveRollsBackWithAudit(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	if err := seedSentinelHold(ctx, s, "did:plc:review", "sentinel:red:volume_spike"); err != nil {
		t.Fatal(err)
	}
	id := seedSentinelReview(t, s, "volume_spike")
	if _, err := s.db.Exec(`CREATE TRIGGER fail_review_audit BEFORE INSERT ON operator_action_audit BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewSentinelFalsePositive(ctx, "did:plc:review", id, "operator", "approved campaign", time.Now()); err == nil {
		t.Fatal("review succeeded without durable audit")
	}
	n, err := s.CountSentinelAnomalies(ctx, "did:plc:review", time.Now().Add(-time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("failed review changed history: %d, %v", n, err)
	}
	m, err := s.GetMember(ctx, "did:plc:review")
	if err != nil || m.Status != StatusSuspended {
		t.Fatalf("failed review unblocked sender: %+v, %v", m, err)
	}
}

func TestSentinelReviewUpgradeIncompleteStore(t *testing.T) {
	path := t.TempDir() + "/relay.db"
	s, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`UPDATE schema_version SET binary_marker = ''; DROP TABLE sentinel_alert_reviews`); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CountSentinelAnomalies(t.Context(), "did:plc:review", time.Now()); err != nil {
		t.Fatalf("schema repair missing review migration: %v", err)
	}
}
