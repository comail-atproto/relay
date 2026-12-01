// SPDX-License-Identifier: AGPL-3.0-or-later
package sentinel

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

type reviewedAlertSender struct{ calls int }

func (s *reviewedAlertSender) Send(context.Context, relaystore.SentinelAlert) error {
	s.calls++
	return nil
}

func TestReviewedFalsePositiveIsNotDeliveredFromEarlierBatch(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := t.Context()
	const did = "did:plc:review-delivery"
	if err = relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	alert := relaystore.SentinelAlert{MemberDID: did, RuleName: "volume_spike", AlertTier: "red", CreatedAt: time.Now().UTC()}
	id, err := store.InsertSentinelAlert(ctx, &alert)
	if err != nil {
		t.Fatal(err)
	}
	alert.ID = id
	// A retry batch can already hold the old alert when its review commits.
	if _, err = store.ReviewSentinelFalsePositive(ctx, did, id, "operator", "approved campaign", time.Now()); err != nil {
		t.Fatal(err)
	}
	sender := &reviewedAlertSender{}
	dispatcher := NewDispatcher(store, sender, 3, nil)
	dispatcher.attempt(ctx, alert)
	if sender.calls != 0 {
		t.Fatal("reviewed false positive was sent from a stale retry batch")
	}
	pending, err := store.ListPendingSentinelAlerts(ctx, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("reviewed false positive remains queued: %+v %v", pending, err)
	}
}
