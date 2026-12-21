// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func rotationKeys(selector string) DomainSigningKeys {
	return DomainSigningKeys{
		Selector: selector,
		RSA:      []byte("rsa-" + selector),
		Ed:       []byte("ed-" + selector),
	}
}

func stageRotationForTest(t *testing.T, s *Store, did, domain, selector string) {
	t.Helper()
	if err := s.StageDKIMRotation(context.Background(), did, domain, rotationKeys(selector)); err != nil {
		t.Fatalf("StageDKIMRotation: %v", err)
	}
}

func TestDKIMRotationStageKeepsActiveSigningKeys(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")

	md, err := s.GetOwnedMemberDomain(ctx, "did:plc:owner", "rotate.example")
	if err != nil || md == nil {
		t.Fatalf("GetOwnedMemberDomain: %v %v", md, err)
	}
	if md.DKIMSelector != "sel1" || string(md.DKIMRSAPriv) != "rsa" || string(md.DKIMEdPriv) != "ed" {
		t.Fatalf("active keys changed while staged: selector=%q rsa=%q ed=%q", md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
	}

	rot, err := s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}
	if rot.State != DKIMRotationStateStaged || rot.PendingSelector != "sel2" ||
		string(rot.PendingRSA) != "rsa-sel2" || string(rot.PendingEd) != "ed-sel2" {
		t.Fatalf("unexpected staged rotation: %+v", rot)
	}
	if rot.ActiveSelector != "sel1" {
		t.Fatalf("active selector = %q, want sel1", rot.ActiveSelector)
	}
}

func TestDKIMRotationRejectsNonOwner(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	err := s.StageDKIMRotation(ctx, "did:plc:intruder", "rotate.example", rotationKeys("sel2"))
	if !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("non-owner stage err = %v, want ErrDomainNotFound", err)
	}
	err = s.StageDKIMRotation(ctx, "did:plc:owner", "missing.example", rotationKeys("sel2"))
	if !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("unknown domain stage err = %v, want ErrDomainNotFound", err)
	}
	if err := s.ActivateDKIMRotation(ctx, "did:plc:intruder", "rotate.example", rotationKeys("sel2")); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("non-owner activate err = %v, want ErrDomainNotFound", err)
	}
}

func TestDKIMRotationSecondStageRejected(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")
	err := s.StageDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys("sel3"))
	if !errors.Is(err, ErrDKIMRotationInProgress) {
		t.Fatalf("second stage err = %v, want ErrDKIMRotationInProgress", err)
	}
}

func TestDKIMRotationStageRejectsActiveSelector(t *testing.T) {
	s := testStore(t)
	const did, domain = "did:plc:owner", "rotate.example"
	insertTestMemberWithDomain(t, s, did, domain)
	if err := s.StageDKIMRotation(t.Context(), did, domain, rotationKeys("SEL1")); !errors.Is(err, ErrDKIMRotationActiveSelector) {
		t.Fatalf("stage with active selector: %v, want ErrDKIMRotationActiveSelector", err)
	}
}

func TestDKIMRotationActivateRejectsReplacementWithSameSelector(t *testing.T) {
	s := testStore(t)
	const did, domain = "did:plc:owner", "rotate.example"
	ctx := t.Context()
	insertTestMemberWithDomain(t, s, did, domain)
	stageRotationForTest(t, s, did, domain, "sel2")
	if err := s.RollbackDKIMRotation(ctx, did, domain); err != nil {
		t.Fatal(err)
	}
	replacement := rotationKeys("sel2")
	replacement.Ed = []byte("replacement Ed25519 key")
	if err := s.StageDKIMRotation(ctx, did, domain, replacement); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateDKIMRotation(ctx, did, domain, rotationKeys("sel2")); !errors.Is(err, ErrDKIMRotationKeysChanged) {
		t.Fatalf("activate after replacement: %v, want ErrDKIMRotationKeysChanged", err)
	}
	if err := s.ActivateDKIMRotation(ctx, did, domain, replacement); err != nil {
		t.Fatalf("activate after verifying the replacement: %v", err)
	}
}

func TestDKIMRotationConcurrentStageAllowsOneWinner(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	const workers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			// Candidate selectors must differ from the active "sel1": staging
			// the active selector is rejected before the in-progress check
			// when no winner has staged yet, which made losers flaky.
			results <- s.StageDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys(fmt.Sprintf("next%d", i)))
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, ErrDKIMRotationInProgress) {
			t.Fatalf("loser err = %v, want ErrDKIMRotationInProgress", err)
		}
	}
	if winners != 1 {
		t.Fatalf("winners = %d, want exactly 1", winners)
	}
}

func TestDKIMRotationActivateSwitchesAndRetainsPrevious(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	if err := s.ActivateDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys("sel2")); !errors.Is(err, ErrDKIMRotationNotStaged) {
		t.Fatalf("activate unstaged err = %v, want ErrDKIMRotationNotStaged", err)
	}

	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")
	if err := s.ActivateDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys("sel2")); err != nil {
		t.Fatalf("ActivateDKIMRotation: %v", err)
	}

	md, err := s.GetOwnedMemberDomain(ctx, "did:plc:owner", "rotate.example")
	if err != nil || md == nil {
		t.Fatalf("GetOwnedMemberDomain: %v %v", md, err)
	}
	if md.DKIMSelector != "sel2" || string(md.DKIMRSAPriv) != "rsa-sel2" || string(md.DKIMEdPriv) != "ed-sel2" {
		t.Fatalf("active keys after activate: selector=%q rsa=%q ed=%q", md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
	}

	rot, err := s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}
	if rot.State != DKIMRotationStateActive || rot.PendingSelector != "" ||
		rot.PreviousSelector != "sel1" || string(rot.PreviousRSA) != "rsa" || string(rot.PreviousEd) != "ed" {
		t.Fatalf("unexpected active rotation: %+v", rot)
	}
	if rot.ActivatedAt.IsZero() {
		t.Fatal("ActivatedAt is zero after activate")
	}
}

func TestDKIMRotationRollbackStagedAndActive(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	// Rollback while staged discards only the pending keys.
	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")
	if err := s.RollbackDKIMRotation(ctx, "did:plc:owner", "rotate.example"); err != nil {
		t.Fatalf("RollbackDKIMRotation staged: %v", err)
	}
	rot, err := s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}
	if rot.State != "" || rot.PendingSelector != "" || rot.ActiveSelector != "sel1" {
		t.Fatalf("rotation after staged rollback: %+v", rot)
	}

	// Rollback while active restores the previous keys as active.
	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")
	if err := s.ActivateDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys("sel2")); err != nil {
		t.Fatalf("ActivateDKIMRotation: %v", err)
	}
	if err := s.RollbackDKIMRotation(ctx, "did:plc:owner", "rotate.example"); err != nil {
		t.Fatalf("RollbackDKIMRotation active: %v", err)
	}
	md, err := s.GetOwnedMemberDomain(ctx, "did:plc:owner", "rotate.example")
	if err != nil || md == nil {
		t.Fatalf("GetOwnedMemberDomain: %v %v", md, err)
	}
	if md.DKIMSelector != "sel1" || string(md.DKIMRSAPriv) != "rsa" || string(md.DKIMEdPriv) != "ed" {
		t.Fatalf("active keys after active rollback: selector=%q rsa=%q ed=%q", md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
	}
	rot, err = s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}
	if rot.State != "" || rot.PreviousSelector != "" || rot.PendingSelector != "" {
		t.Fatalf("rotation after active rollback: %+v", rot)
	}

	if err := s.RollbackDKIMRotation(ctx, "did:plc:owner", "rotate.example"); !errors.Is(err, ErrDKIMRotationNotActive) {
		t.Fatalf("rollback with no rotation err = %v, want ErrDKIMRotationNotActive", err)
	}
}

func TestDKIMRotationRetireWaitsForOverlapWindow(t *testing.T) {
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:owner", "rotate.example")
	ctx := context.Background()

	stageRotationForTest(t, s, "did:plc:owner", "rotate.example", "sel2")
	if err := s.ActivateDKIMRotation(ctx, "did:plc:owner", "rotate.example", rotationKeys("sel2")); err != nil {
		t.Fatalf("ActivateDKIMRotation: %v", err)
	}
	rot, err := s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}

	tooSoon := rot.ActivatedAt.Add(DKIMRotationOverlapWindow - time.Hour)
	if err := s.RetirePreviousDKIMRotation(ctx, "did:plc:owner", "rotate.example", tooSoon); !errors.Is(err, ErrDKIMRotationOverlapNotElapsed) {
		t.Fatalf("early retire err = %v, want ErrDKIMRotationOverlapNotElapsed", err)
	}

	after := rot.ActivatedAt.Add(DKIMRotationOverlapWindow)
	if err := s.RetirePreviousDKIMRotation(ctx, "did:plc:owner", "rotate.example", after); err != nil {
		t.Fatalf("RetirePreviousDKIMRotation: %v", err)
	}
	rot, err = s.GetDKIMRotation(ctx, "did:plc:owner", "rotate.example")
	if err != nil {
		t.Fatalf("GetDKIMRotation: %v", err)
	}
	if rot.State != "" || rot.PreviousSelector != "" || rot.ActiveSelector != "sel2" {
		t.Fatalf("rotation after retire: %+v", rot)
	}
	// Rollback is no longer possible once the previous keys are retired.
	if err := s.RollbackDKIMRotation(ctx, "did:plc:owner", "rotate.example"); !errors.Is(err, ErrDKIMRotationNotActive) {
		t.Fatalf("rollback after retire err = %v, want ErrDKIMRotationNotActive", err)
	}
}

func TestRotateLegacyDKIMRowsKeepsActivatedKeys(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO domain_mail_state
		(domain, member_did, selector, dkim_rsa_privkey, dkim_ed_privkey)
		VALUES ('first.example', 'did:plc:owner', 'old', x'01', x'02'),
		       ('second.example', 'did:plc:owner', 'old', x'01', x'02')`); err != nil {
		t.Fatal(err)
	}
	// Switch the other domain's keypair after the scan and before its update.
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER activate_dkim AFTER UPDATE ON domain_mail_state
		WHEN OLD.selector = 'old' AND NEW.selector = 'old'
		BEGIN
			UPDATE domain_mail_state SET selector = 'new', dkim_rsa_privkey = x'03', dkim_ed_privkey = x'04'
			WHERE domain <> NEW.domain AND selector = 'old';
		END`); err != nil {
		t.Fatal(err)
	}

	got, err := s.RotateLegacyDKIMRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rotated != 1 || got.Skipped != 1 {
		t.Errorf("encryption result = %+v, want one rotated and one skipped", got)
	}
	var intact int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM domain_mail_state
		WHERE selector = 'new' AND dkim_rsa_privkey = x'03' AND dkim_ed_privkey = x'04'`).Scan(&intact); err != nil {
		t.Fatal(err)
	}
	if intact != 1 {
		t.Error("legacy encryption overwrote the activated keypair")
	}
}
