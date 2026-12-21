// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"errors"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type fakePDSAttemptHost struct {
	claimErr, readErr     error
	claims, reads, writes int
	last                  []pdsOutcome
	state                 pdsState
	raw                   []byte
	failClaimOnce         bool
	tokens                []string
}

func runPDSAttempt(ctx context.Context, host pdsAttemptHost, actor string, claim pdsClaim, deliver func(context.Context, pdsState, []byte) ([]pdsOutcome, error)) ([]pdsOutcome, error) {
	claim.TargetDigest = pdsTargetDigest(pdsTarget{RepoDID: actor})
	return runPDSAttemptWithPreparation(ctx, host, actor, claim, nil, nil, deliver)
}

func (f *fakePDSAttemptHost) resolve(_ context.Context, actor string) (pdsTarget, error) {
	return pdsTarget{RepoDID: actor}, nil
}
func (f *fakePDSAttemptHost) claim(_ context.Context, _ pdsTarget, c pdsClaim) (pdsState, error) {
	f.claims++
	f.tokens = append(f.tokens, c.ClaimToken)
	if f.failClaimOnce {
		f.failClaimOnce = false
		return pdsState{}, errors.New("lost response")
	}
	if f.state.Intent.OperationID == "" {
		return pdsState{Intent: pdsIntent{OperationID: c.OperationID}}, f.claimErr
	}
	return f.state, f.claimErr
}

func TestPDSAttemptRetriesLostClaimWithSameToken(t *testing.T) {
	host := &fakePDSAttemptHost{failClaimOnce: true, readErr: errors.New("unavailable")}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}}
	_, _ = runPDSAttempt(t.Context(), host, "did:plc:actor", claim, func(context.Context, pdsState, []byte) ([]pdsOutcome, error) {
		t.Fatal("unexpected send")
		return nil, nil
	})
	if host.claims != 2 || len(host.tokens) != 2 || host.tokens[0] == "" || host.tokens[0] != host.tokens[1] || host.writes != 1 {
		t.Fatalf("claims=%d writes=%d", host.claims, host.writes)
	}
}
func (f *fakePDSAttemptHost) message(_ context.Context, _ pdsTarget, claim pdsClaim, state pdsState) ([]byte, error) {
	if state.message != nil && !claim.readAfterPreparation {
		return bytes.Clone(state.message), nil
	}
	f.reads++
	return append([]byte(nil), f.raw...), f.readErr
}
func (f *fakePDSAttemptHost) recordResult(_ context.Context, _ pdsTarget, _ pdsClaim, outcomes []pdsOutcome) error {
	f.writes++
	f.last = outcomes
	return nil
}
func TestPDSAttemptClaimsBeforeDeliveryAndRecordsReadFailure(t *testing.T) {
	host := &fakePDSAttemptHost{claimErr: errors.New("already claimed")}
	calls := 0
	deliver := func(context.Context, pdsState, []byte) ([]pdsOutcome, error) { calls++; return nil, nil }
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}}
	if _, err := runPDSAttempt(t.Context(), host, "did:plc:actor", claim, deliver); err == nil || host.reads != 0 || host.writes != 0 || calls != 0 {
		t.Fatal("duplicate reached delivery")
	}
	host.claimErr = nil
	host.readErr = errors.New("read failed")
	_, err := runPDSAttempt(t.Context(), host, "did:plc:actor", claim, deliver)
	if err == nil || host.reads != 1 || host.writes != 1 || calls != 0 || len(host.last) != 1 || host.last[0].Status != "retry" {
		t.Fatalf("host=%+v calls=%d err=%v", host, calls, err)
	}
}

type atomicPDSHost struct {
	mu    sync.Mutex
	token string
}

func (h *atomicPDSHost) resolve(_ context.Context, actor string) (pdsTarget, error) {
	return pdsTarget{RepoDID: actor}, nil
}
func (h *atomicPDSHost) claim(_ context.Context, _ pdsTarget, c pdsClaim) (pdsState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.token != "" && h.token != c.ClaimToken {
		return pdsState{}, errors.New("claim conflict")
	}
	h.token = c.ClaimToken
	return pdsState{Intent: pdsIntent{OperationID: c.OperationID}}, nil
}
func (*atomicPDSHost) message(context.Context, pdsTarget, pdsClaim, pdsState) ([]byte, error) {
	return []byte("synthetic"), nil
}
func (*atomicPDSHost) recordResult(context.Context, pdsTarget, pdsClaim, []pdsOutcome) error {
	return nil
}
func TestConcurrentPDSAttemptsHaveOneHostClaimWinner(t *testing.T) {
	host := &atomicPDSHost{}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}}
	var group sync.WaitGroup
	var sends atomic.Int32
	for range 2 {
		group.Go(func() {
			_, _ = runPDSAttempt(t.Context(), host, "did:plc:actor", claim, func(context.Context, pdsState, []byte) ([]pdsOutcome, error) {
				sends.Add(1)
				return []pdsOutcome{{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250}}, nil
			})
		})
	}
	group.Wait()
	if sends.Load() != 1 {
		t.Fatalf("sends=%d", sends.Load())
	}
}

func TestPDSAttemptRechecksSentAfterAccounting(t *testing.T) {
	actor := "did:plc:actor"
	claim := pdsClaim{TargetDigest: pdsTargetDigest(pdsTarget{RepoDID: actor}), OperationID: "op", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}}
	host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{OperationID: claim.OperationID}, message: []byte("previously in Sent")}}
	removed := errors.New("message left Sent")
	prepare := func(context.Context) error {
		host.readErr = removed
		return nil
	}
	_, err := runPDSAttemptWithPreparation(t.Context(), host, actor, claim, nil, prepare, func(context.Context, pdsState, []byte) ([]pdsOutcome, error) {
		t.Fatal("delivered a message removed during accounting")
		return nil, nil
	})
	if !errors.Is(err, removed) || host.reads != 1 || host.writes != 1 || host.last[0].Status != "retry" {
		t.Fatalf("reads=%d writes=%d outcomes=%v err=%v", host.reads, host.writes, host.last, err)
	}
}

func TestPDSAttemptPreparesAccountingBeforeFailedMessageRead(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	host := &fakePDSAttemptHost{readErr: errors.New("temporary read failure")}
	claim := pdsClaim{OperationID: "op-read", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}}
	claim.TargetDigest = pdsTargetDigest(pdsTarget{RepoDID: actor})
	prepare := func(ctx context.Context) error {
		_, err := store.PreparePDSAccounting(ctx, actor, claim.OperationID, claim.Attempt, claim.Recipients)
		return err
	}
	deliver := func(context.Context, pdsState, []byte) ([]pdsOutcome, error) {
		return []pdsOutcome{{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250}}, nil
	}
	if _, err := runPDSAttemptWithPreparation(t.Context(), host, actor, claim, nil, prepare, deliver); err == nil || host.writes != 1 || host.last[0].Status != "retry" {
		t.Fatalf("host=%+v err=%v", host, err)
	}
	claim.Attempt = 2
	host.readErr = nil
	host.raw = []byte("synthetic")
	if _, err := runPDSAttemptWithPreparation(t.Context(), host, actor, claim, nil, prepare, deliver); err != nil {
		t.Fatal(err)
	}
}

func TestPDSAttemptRejectsDifferentTargetBeforeClaim(t *testing.T) {
	host := &fakePDSAttemptHost{}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, Recipients: []string{"bob@example.test"}, TargetDigest: "sha256-wrong"}
	_, err := runPDSAttemptWithPreparation(t.Context(), host, "did:plc:actor", claim, nil, nil, func(context.Context, pdsState, []byte) ([]pdsOutcome, error) {
		t.Fatal("unexpected delivery")
		return nil, nil
	})
	if err == nil || host.claims != 0 {
		t.Fatalf("err=%v claims=%d", err, host.claims)
	}
}

func TestPDSTargetDigestContract(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", Origin: "https://pds.example", SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.mailbox/primary", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Epoch: "1", AuthorityCertificateSHA256: strings.Repeat("a", 64), AuthorityCertificateGeneration: "official-v3"}
	if got := pdsTargetDigest(target); got != "sha256-3f62759c265305cd11c4bdc83a8d51389c99cfb865b248af893d7dad373f476f" {
		t.Fatalf("target digest = %s", got)
	}
}
