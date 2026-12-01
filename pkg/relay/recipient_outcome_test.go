// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"errors"
	"testing"
)

func TestAggregateRecipientOutcomes_AllSucceeded(t *testing.T) {
	outcomes := []RecipientOutcome{
		{Recipient: "a@x.com", MsgID: 1},
		{Recipient: "b@x.com", MsgID: 2},
		{Recipient: "c@x.com", MsgID: 3},
	}

	succeeded, failed, retryAll, lastErr := AggregateRecipientOutcomes(outcomes)

	if succeeded != 3 {
		t.Errorf("succeeded = %d, want 3", succeeded)
	}
	if failed != 0 {
		t.Errorf("failed = %d, want 0", failed)
	}
	if retryAll {
		t.Error("retryAll = true, want false (any success means accept)")
	}
	if lastErr != nil {
		t.Errorf("lastErr = %v, want nil", lastErr)
	}
}

func TestAggregateRecipientOutcomes_AllFailed(t *testing.T) {
	bad := errors.New("queue full")
	outcomes := []RecipientOutcome{
		{Recipient: "a@x.com", Err: bad},
		{Recipient: "b@x.com", Err: bad},
	}

	succeeded, failed, retryAll, lastErr := AggregateRecipientOutcomes(outcomes)

	if succeeded != 0 {
		t.Errorf("succeeded = %d, want 0", succeeded)
	}
	if failed != 2 {
		t.Errorf("failed = %d, want 2", failed)
	}
	if !retryAll {
		t.Error("retryAll = false, want true (zero successes → caller must reject DATA)")
	}
	if lastErr != bad {
		t.Errorf("lastErr = %v, want %v", lastErr, bad)
	}
}

func TestAggregateRecipientOutcomes_PartialFailure_AcceptsAnyway(t *testing.T) {
	// This is the regression fix for #226: when 1..N-1 enqueued and N failed,
	// we MUST NOT signal retry — that would duplicate 1..N-1.
	bad := errors.New("spool I/O error")
	outcomes := []RecipientOutcome{
		{Recipient: "a@x.com", MsgID: 1},
		{Recipient: "b@x.com", MsgID: 2},
		{Recipient: "c@x.com", MsgID: 3, Err: bad},
	}

	succeeded, failed, retryAll, lastErr := AggregateRecipientOutcomes(outcomes)

	if succeeded != 2 {
		t.Errorf("succeeded = %d, want 2", succeeded)
	}
	if failed != 1 {
		t.Errorf("failed = %d, want 1", failed)
	}
	if retryAll {
		t.Fatal("retryAll = true would cause client to retry DATA, duplicating recipients a@x.com and b@x.com — this is the bug #226 fixes")
	}
	if lastErr != bad {
		t.Errorf("lastErr = %v, want %v", lastErr, bad)
	}
}

func TestAggregateRecipientOutcomes_FailureFirst_StillAcceptsIfAnySucceed(t *testing.T) {
	// Order shouldn't matter — even if the first recipient failed, as long
	// as at least one later recipient succeeded we still accept the DATA
	// because retrying would duplicate the later success.
	bad := errors.New("DKIM sign error")
	outcomes := []RecipientOutcome{
		{Recipient: "a@x.com", Err: bad},
		{Recipient: "b@x.com", MsgID: 2},
	}

	succeeded, failed, retryAll, _ := AggregateRecipientOutcomes(outcomes)

	if succeeded != 1 || failed != 1 {
		t.Errorf("succeeded=%d failed=%d, want 1/1", succeeded, failed)
	}
	if retryAll {
		t.Error("retryAll = true on partial success — would duplicate b@x.com on retry")
	}
}

func TestAggregateRecipientOutcomes_Empty(t *testing.T) {
	succeeded, failed, retryAll, lastErr := AggregateRecipientOutcomes(nil)

	if succeeded != 0 || failed != 0 {
		t.Errorf("counts non-zero on empty input: succeeded=%d failed=%d", succeeded, failed)
	}
	if retryAll {
		// Empty input means "no recipients to deliver" — the caller should
		// not have invoked the loop at all. We choose retryAll=false here
		// because there's nothing to retry.
		t.Error("retryAll = true on empty outcomes — should be false (nothing to retry)")
	}
	if lastErr != nil {
		t.Errorf("lastErr = %v on empty, want nil", lastErr)
	}
}

func TestAggregateRecipientOutcomes_LastErrIsTheLastFailure(t *testing.T) {
	// When multiple failures occur, lastErr should be deterministic — the
	// last one in iteration order, so logs are reproducible.
	first := errors.New("first failure")
	second := errors.New("second failure")
	outcomes := []RecipientOutcome{
		{Recipient: "a@x.com", Err: first},
		{Recipient: "b@x.com", Err: second},
	}

	_, _, _, lastErr := AggregateRecipientOutcomes(outcomes)

	if lastErr != second {
		t.Errorf("lastErr = %v, want %v (iteration order should pick the last)", lastErr, second)
	}
}
