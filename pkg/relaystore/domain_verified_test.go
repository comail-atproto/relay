// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

type recordingDomainVerifiedNotifier struct {
	recordingMemberStateNotifier
	mu       sync.Mutex
	verified []DomainVerifiedTransition
	err      error
}

func (r *recordingDomainVerifiedNotifier) NotifyDomainVerified(_ context.Context, _ *sql.Tx, transition DomainVerifiedTransition) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.verified = append(r.verified, transition)
	return nil
}

func verifiedEnrollment(did, domain string, withMember bool) (*Member, *MemberDomain) {
	now := time.Now().UTC()
	var m *Member
	if withMember {
		m = &Member{DID: did, Status: StatusPending, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}
	}
	return m, &MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("h"), DKIMRSAPriv: []byte("r"), DKIMEdPriv: []byte("e"),
		DKIMSelector: "sel", CreatedAt: now,
	}
}

func listDomainVerified(t *testing.T, s *Store, did string) []RelayEvent {
	t.Helper()
	rows, err := s.ListRelayEventsByCursor(context.Background(), ListRelayEventsByCursorFilter{
		SenderDID: did,
		Selectors: []EventTypeSelector{{ActionName: RelayEventDomainVerified}},
	})
	if err != nil {
		t.Fatalf("ListRelayEventsByCursor: %v", err)
	}
	return rows
}

func TestEnrollVerifiedMemberRecordsExactlyOneEvent(t *testing.T) {
	s := testStore(t)
	notifier := &recordingDomainVerifiedNotifier{}
	s.SetMemberStateNotifier(notifier)
	ctx := context.Background()
	const did = "did:plc:domainverified"

	m, d := verifiedEnrollment(did, "one.example", true)
	if err := s.EnrollVerifiedMember(ctx, m, d); err != nil {
		t.Fatalf("EnrollVerifiedMember: %v", err)
	}
	// Replay (same domain): refused by the member_domains primary key, and
	// the whole transaction, event included, rolls back.
	if err := s.EnrollVerifiedMember(ctx, nil, d); err == nil {
		t.Fatal("re-verifying an enrolled domain succeeded, want primary-key refusal")
	}

	rows := listDomainVerified(t, s, did)
	if len(rows) != 1 {
		t.Fatalf("domain_verified rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.SenderDomain != "one.example" || row.RecipientDomain != "" || row.SMTPCode != nil || row.KafkaOffset >= 0 {
		t.Errorf("row = %+v, want sender domain only and a relay-local negative offset", row)
	}
	if len(notifier.verified) != 1 {
		t.Fatalf("notifications = %d, want 1", len(notifier.verified))
	}
	if got := notifier.verified[0]; got.MemberDID != did || got.Domain != "one.example" || got.EventID != row.ID || !got.VerifiedAt.Equal(row.EventTimestamp) {
		t.Errorf("transition = %+v, want to match pull row id=%d ts=%s", got, row.ID, row.EventTimestamp)
	}

	// A second domain is its own crossing, with its own unique offset.
	_, d2 := verifiedEnrollment(did, "two.example", false)
	if err := s.EnrollVerifiedMember(ctx, nil, d2); err != nil {
		t.Fatalf("EnrollVerifiedMember second domain: %v", err)
	}
	if got := len(listDomainVerified(t, s, did)); got != 2 {
		t.Fatalf("domain_verified rows after second domain = %d, want 2", got)
	}

	// The Kafka resume hint is never moved by relay-local rows.
	if last, err := s.LastKafkaOffset(ctx); err != nil || last >= 0 {
		t.Errorf("LastKafkaOffset = %d, %v; relay-local rows must stay negative", last, err)
	}
}

func TestEnrollMemberFixtureDoesNotRecordVerification(t *testing.T) {
	s := testStore(t)
	m, d := verifiedEnrollment("did:plc:fixture", "fixture.example", true)
	if err := s.EnrollMember(context.Background(), m, d); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}
	if got := len(listDomainVerified(t, s, "did:plc:fixture")); got != 0 {
		t.Fatalf("EnrollMember recorded %d domain_verified rows, want 0", got)
	}
}

func TestEnrollVerifiedMemberRollsBackWhenOutboxProjectionFails(t *testing.T) {
	s := testStore(t)
	s.SetMemberStateNotifier(&recordingDomainVerifiedNotifier{err: errors.New("outbox unavailable")})
	ctx := context.Background()

	m, d := verifiedEnrollment("did:plc:verifyrollback", "rollback.example", true)
	err := s.EnrollVerifiedMember(ctx, m, d)
	if err == nil || !errors.Is(err, ErrMemberStateNotification) {
		t.Fatalf("EnrollVerifiedMember error = %v, want ErrMemberStateNotification", err)
	}
	if md, err := s.GetMemberDomain(ctx, "rollback.example"); err != nil || md != nil {
		t.Fatalf("domain row after rollback = %+v, %v; want none", md, err)
	}
	if got := len(listDomainVerified(t, s, "did:plc:verifyrollback")); got != 0 {
		t.Fatalf("domain_verified rows after rollback = %d, want 0", got)
	}
}

func TestEnrollVerifiedMemberConcurrentRecordsOneEvent(t *testing.T) {
	s := testStore(t)
	notifier := &recordingDomainVerifiedNotifier{}
	s.SetMemberStateNotifier(notifier)
	insertTestMemberWithDomain(t, s, "did:plc:racer", "racer-home.example")

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, d := verifiedEnrollment("did:plc:racer", "race.example", false)
			errs <- s.EnrollVerifiedMember(context.Background(), nil, d)
		}()
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("successful concurrent verifications = %d, want 1", ok)
	}
	if got := len(listDomainVerified(t, s, "did:plc:racer")); got != 1 {
		t.Fatalf("domain_verified rows = %d, want 1", got)
	}
	if len(notifier.verified) != 1 {
		t.Fatalf("notifications = %d, want 1", len(notifier.verified))
	}
}
