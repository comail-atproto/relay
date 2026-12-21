// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestSubmissionSigningFailureDoesNotConsumeQuota(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	rig.h.operatorKeys = nil
	at := time.Now().UTC()
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"bob@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if err != nil || len(outcomes) != 1 || outcomes[0].Err == nil {
		t.Fatalf("outcomes=%+v err=%v; want signing failure", outcomes, err)
	}
	for _, window := range []struct {
		kind string
		at   time.Time
	}{{relaystore.WindowHourly, at.Truncate(time.Hour)}, {relaystore.WindowDaily, at.Truncate(24 * time.Hour)}} {
		account, err := rig.store.GetRateCount(t.Context(), rig.did, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		domain, err := rig.store.GetDomainRateCount(t.Context(), rig.did, rig.domain, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		if account != 0 || domain != 0 {
			t.Errorf("%s counts account=%d domain=%d, want zero", window.kind, account, domain)
		}
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatal("signing failure queued a message")
	}
}

func TestSubmissionPartialInsertFailureRefundsOnlyFailedRecipient(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	if _, err := rig.store.SQLDB().Exec(`CREATE TRIGGER reject_recipient BEFORE INSERT ON messages WHEN NEW.to_addr = 'failed@example.test' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	at := time.Now().UTC()
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"failed@example.test", "ok@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if err != nil || len(outcomes) != 2 || outcomes[0].Err == nil || outcomes[1].Err != nil {
		t.Fatalf("outcomes=%+v err=%v", outcomes, err)
	}
	for _, window := range []struct {
		kind string
		at   time.Time
	}{{relaystore.WindowHourly, at.Truncate(time.Hour)}, {relaystore.WindowDaily, at.Truncate(24 * time.Hour)}} {
		account, err := rig.store.GetRateCount(t.Context(), rig.did, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		domain, err := rig.store.GetDomainRateCount(t.Context(), rig.did, rig.domain, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		if account != 1 || domain != 1 {
			t.Errorf("%s counts account=%d domain=%d, want one", window.kind, account, domain)
		}
	}
	if rig.h.queue.Depth() != 1 {
		t.Fatal("successful recipient was not queued")
	}
}

func TestSubmissionEnqueueFailureKeepsQuota(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	at := time.Now().UTC()
	outcomes, err := rig.h.acceptWithDelivery(t.Context(), member, "alice@"+rig.domain, []string{"bob@example.test"}, []byte(minimalRFC5322(rig.domain)), false, func(context.Context, *relay.QueueEntry) (bool, error) {
		return false, errors.New("uncertain enqueue")
	}, nil)
	if err != nil || len(outcomes) != 1 || outcomes[0].Err == nil {
		t.Fatalf("outcomes=%+v err=%v", outcomes, err)
	}
	for _, window := range []struct {
		kind string
		at   time.Time
	}{{relaystore.WindowHourly, at.Truncate(time.Hour)}, {relaystore.WindowDaily, at.Truncate(24 * time.Hour)}} {
		account, err := rig.store.GetRateCount(t.Context(), rig.did, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		domain, err := rig.store.GetDomainRateCount(t.Context(), rig.did, rig.domain, window.kind, window.at)
		if err != nil {
			t.Fatal(err)
		}
		if account != 1 || domain != 1 {
			t.Errorf("%s counts account=%d domain=%d, want one", window.kind, account, domain)
		}
	}
}
