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

type recordingMemberStateNotifier struct {
	member []MemberStatusTransition
	domain []DomainPauseTransition
}

func (r *recordingMemberStateNotifier) NotifyMemberStatusTransition(_ context.Context, _ *sql.Tx, transition MemberStatusTransition) error {
	r.member = append(r.member, transition)
	return nil
}

func (r *recordingMemberStateNotifier) NotifyDomainPauseTransition(_ context.Context, _ *sql.Tx, transition DomainPauseTransition) error {
	r.domain = append(r.domain, transition)
	return nil
}

type failingMemberStateNotifier struct{ err error }

func (f failingMemberStateNotifier) NotifyMemberStatusTransition(context.Context, *sql.Tx, MemberStatusTransition) error {
	return f.err
}

func (f failingMemberStateNotifier) NotifyDomainPauseTransition(context.Context, *sql.Tx, DomainPauseTransition) error {
	return f.err
}

type blockingMemberStateNotifier struct {
	mu          sync.Mutex
	member      []MemberStatusTransition
	firstCalled chan struct{}
	release     chan struct{}
	once        sync.Once
}

func (n *blockingMemberStateNotifier) NotifyMemberStatusTransition(_ context.Context, _ *sql.Tx, transition MemberStatusTransition) error {
	n.mu.Lock()
	n.member = append(n.member, transition)
	n.mu.Unlock()
	if transition.CurrentStatus == StatusSuspended {
		n.once.Do(func() { close(n.firstCalled) })
		<-n.release
	}
	return nil
}

func (n *blockingMemberStateNotifier) NotifyDomainPauseTransition(context.Context, *sql.Tx, DomainPauseTransition) error {
	return nil
}

func TestUpdateMemberStatusNotifiesOnlyOnLifecycleTransition(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:healthstatus", "health.example")
	recorder := &recordingMemberStateNotifier{}
	s.SetMemberStateNotifier(recorder)

	ctx := context.Background()
	if err := s.UpdateMemberStatus(ctx, "did:plc:healthstatus", StatusSuspended, "manual review"); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := s.UpdateMemberStatus(ctx, "did:plc:healthstatus", StatusSuspended, "reason refresh"); err != nil {
		t.Fatalf("repeat suspend: %v", err)
	}
	if err := s.UpdateMemberStatus(ctx, "did:plc:healthstatus", StatusActive, ""); err != nil {
		t.Fatalf("reactivate: %v", err)
	}

	if len(recorder.member) != 2 {
		t.Fatalf("member transitions = %d, want 2: %+v", len(recorder.member), recorder.member)
	}
	if got := recorder.member[0]; got.PreviousStatus != StatusActive || got.CurrentStatus != StatusSuspended || got.Reason != "manual review" {
		t.Errorf("suspend transition = %+v", got)
	}
	if got := recorder.member[1]; got.PreviousStatus != StatusSuspended || got.CurrentStatus != StatusActive {
		t.Errorf("reactivate transition = %+v", got)
	}
}

func TestDomainPauseNotifiesOnlyOnPauseStateTransition(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:healthdomain", "paused.example")
	recorder := &recordingMemberStateNotifier{}
	s.SetMemberStateNotifier(recorder)

	ctx := context.Background()
	if err := s.PauseDomain(ctx, "paused.example", "bounce threshold"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if err := s.PauseDomain(ctx, "paused.example", "reason refresh"); err != nil {
		t.Fatalf("repeat pause: %v", err)
	}
	if err := s.UnpauseDomain(ctx, "paused.example"); err != nil {
		t.Fatalf("unpause: %v", err)
	}
	if err := s.UnpauseDomain(ctx, "paused.example"); err != nil {
		t.Fatalf("repeat unpause: %v", err)
	}

	if len(recorder.domain) != 2 {
		t.Fatalf("domain transitions = %d, want 2: %+v", len(recorder.domain), recorder.domain)
	}
	if got := recorder.domain[0]; got.MemberDID != "did:plc:healthdomain" || !got.Paused || got.Reason != "bounce threshold" {
		t.Errorf("pause transition = %+v", got)
	}
	if got := recorder.domain[1]; got.MemberDID != "did:plc:healthdomain" || got.Paused || got.Reason != "reason refresh" {
		t.Errorf("unpause transition = %+v", got)
	}
}

func TestMemberLifecycleRollsBackWhenOutboxProjectionFails(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:healthrollback", "rollback.example")
	s.SetMemberStateNotifier(failingMemberStateNotifier{err: errors.New("outbox unavailable")})

	err := s.UpdateMemberStatus(context.Background(), "did:plc:healthrollback", StatusSuspended, "manual review")
	if err == nil || !errors.Is(err, ErrMemberStateNotification) {
		t.Fatalf("UpdateMemberStatus error = %v, want ErrMemberStateNotification", err)
	}
	member, getErr := s.GetMember(context.Background(), "did:plc:healthrollback")
	if getErr != nil {
		t.Fatalf("GetMember: %v", getErr)
	}
	if member.Status != StatusActive {
		t.Fatalf("status = %q, want rollback to %q", member.Status, StatusActive)
	}

	err = s.PauseDomain(context.Background(), "rollback.example", "bounce threshold")
	if err == nil || !errors.Is(err, ErrMemberStateNotification) {
		t.Fatalf("PauseDomain error = %v, want ErrMemberStateNotification", err)
	}
	_, _, paused, pauseErr := s.GetDomainPauseInfo(context.Background(), "rollback.example")
	if pauseErr != nil {
		t.Fatalf("GetDomainPauseInfo: %v", pauseErr)
	}
	if paused {
		t.Fatal("domain remained paused after outbox projection failed")
	}
}

func TestMemberLifecycleTransitionsSerializeAroundTransactionalOutbox(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:healthserialized", "serialized.example")
	notifier := &blockingMemberStateNotifier{
		firstCalled: make(chan struct{}),
		release:     make(chan struct{}),
	}
	s.SetMemberStateNotifier(notifier)

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- s.UpdateMemberStatus(context.Background(), "did:plc:healthserialized", StatusSuspended, "manual review")
	}()
	select {
	case <-notifier.firstCalled:
	case <-time.After(time.Second):
		t.Fatal("suspend transition did not reach notifier")
	}

	secondDone := make(chan error, 1)
	go func() {
		secondDone <- s.UpdateMemberStatus(context.Background(), "did:plc:healthserialized", StatusActive, "")
	}()
	select {
	case err := <-secondDone:
		t.Fatalf("reactivation completed before suspend transaction committed: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	close(notifier.release)
	if err := <-firstDone; err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("reactivate: %v", err)
	}

	notifier.mu.Lock()
	transitions := append([]MemberStatusTransition(nil), notifier.member...)
	notifier.mu.Unlock()
	if len(transitions) != 2 || transitions[0].PreviousStatus != StatusActive || transitions[0].CurrentStatus != StatusSuspended || transitions[1].PreviousStatus != StatusSuspended || transitions[1].CurrentStatus != StatusActive {
		t.Fatalf("serialized transitions = %+v", transitions)
	}
}
