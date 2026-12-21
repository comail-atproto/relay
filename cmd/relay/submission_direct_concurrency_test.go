// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// A PDS send delivered one recipient at a time, so a 10-recipient send took
// about 3.8 s with 300 ms MX handshakes. Deliveries to different domains now
// overlap, at most pdsDeliveryConcurrency at once; one domain stays serial;
// outcomes keep recipient order.
func TestDirectDeliveryOverlapsDomainsInOrder(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	before := mwd.SendCount
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	var recipients []string
	for i := range 8 {
		recipients = append(recipients, fmt.Sprintf("rcpt%d@domain%d.example", i, i))
	}
	recipients = append(recipients, "a@same.example", "b@same.example")
	var mu sync.Mutex
	active, peak := 0, 0
	activeByDomain := map[string]int{}
	overlap := make(chan struct{})
	var overlapOnce sync.Once
	delivered := map[string]bool{}
	outcomes, err := rig.h.acceptWithDelivery(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), false, func(_ context.Context, entry *relay.QueueEntry) (bool, error) {
		domain := recipientDomain(entry.To.Email)
		mu.Lock()
		active++
		activeByDomain[domain]++
		peak = max(peak, active)
		if activeByDomain[domain] > 1 {
			mu.Unlock()
			t.Errorf("two deliveries to %s ran at once", domain)
			return true, nil
		}
		if active > 1 {
			overlapOnce.Do(func() { close(overlap) })
		}
		mu.Unlock()
		// Wait for a second delivery to start instead of sleeping a fixed time.
		select {
		case <-overlap:
		case <-time.After(10 * time.Second):
		}
		mu.Lock()
		defer mu.Unlock()
		active--
		activeByDomain[domain]--
		delivered[entry.To.Email] = true
		if entry.To.Email == "rcpt3@domain3.example" {
			return false, errors.New("delivery could not start")
		}
		return true, nil
	}, nil)
	if err != nil || len(outcomes) != len(recipients) {
		t.Fatalf("outcomes=%d err=%v", len(outcomes), err)
	}
	if peak < 2 || peak > pdsDeliveryConcurrency {
		t.Fatalf("peak concurrent deliveries = %d, want 2..%d", peak, pdsDeliveryConcurrency)
	}
	for i, outcome := range outcomes {
		if outcome.Recipient != recipients[i] || !delivered[recipients[i]] {
			t.Fatalf("outcome %d is %q, delivered=%v", i, outcome.Recipient, delivered[recipients[i]])
		}
		if (outcome.Err != nil) != (i == 3) {
			t.Fatalf("outcome %d err=%v", i, outcome.Err)
		}
	}
	message, err := rig.store.GetMessage(t.Context(), outcomes[3].MsgID)
	if err != nil || message.Status != relaystore.MsgFailed {
		t.Fatalf("failed delivery left message %+v err=%v", message, err)
	}
	after, err := rig.store.GetMember(t.Context(), rig.did)
	if err != nil || after.SendCount != before+int64(len(recipients)-1) {
		t.Fatalf("send count %d -> %v (err %v), want +%d", before, after, err, len(recipients)-1)
	}
}

func TestDirectDeliveryPanicFailsOnlyThatRecipient(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	outcomes, err := rig.h.acceptWithDelivery(t.Context(), member, "alice@"+rig.domain, []string{"boom@one.example", "ok@two.example"}, []byte(minimalRFC5322(rig.domain)), false, func(_ context.Context, entry *relay.QueueEntry) (bool, error) {
		if entry.To.Email == "boom@one.example" {
			panic("synthetic delivery panic")
		}
		return true, nil
	}, nil)
	if err != nil || len(outcomes) != 2 || outcomes[0].Err == nil || outcomes[1].Err != nil {
		t.Fatalf("outcomes=%+v err=%v", outcomes, err)
	}
}
