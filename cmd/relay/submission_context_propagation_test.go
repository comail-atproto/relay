// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Cancellation must reach stored consent and policy checks before rate debit
// or message persistence.

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestAcceptWithOutcomes_PropagatesCancelledContext(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if mwd == nil || len(mwd.Domains) == 0 {
		t.Fatal("Lookup returned nil/empty member")
	}
	matched := mwd.Domains[0]
	authMember := &relay.AuthMember{
		DID:          mwd.DID,
		Domain:       matched.Domain,
		Status:       mwd.Status,
		SendCount:    mwd.SendCount,
		DKIMKeys:     matched.DKIMKeys,
		DKIMSelector: matched.DKIMSelector,
		HourlyLimit:  mwd.HourlyLimit,
		DailyLimit:   mwd.DailyLimit,
		CreatedAt:    mwd.CreatedAt,
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = rig.h.AcceptWithOutcomes(ctx, authMember, "alice@"+rig.domain, []string{"bob@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil — context is not being propagated to the downstream rate-limit call")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected wrapped context.Canceled, got %v", err)
	}
}

func TestSendAPI_ClientCancellationPropagates(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	req := authedRequest(rig, body)
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, req)

	if rec.Code == 200 {
		t.Fatalf("got 200 OK with a cancelled request context — pipeline ran to completion; body=%q", rec.Body.String())
	}
}

func minimalRFC5322(domain string) string {
	return strings.Join([]string{
		"From: alice@" + domain,
		"To: bob@example.test",
		"Subject: hi",
		"",
		"hello",
	}, "\r\n")
}
