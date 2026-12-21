// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestInboxComplaintHoldDoesNotBlockBuilders(t *testing.T) {
	rig := newInboxAliasRig(t)
	var active atomic.Bool
	active.Store(true)
	client := &http.Client{Transport: stubRoundTripper{fn: func(r *http.Request) *http.Response {
		body := `{"labels":{}}`
		if active.Load() && r.URL.Query().Get("entity_id") == aliasTestActor {
			body = `{"labels":{"complaint_received":{"status":1}}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
	}}}
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer("http://osprey.invalid", client)

	err := rig.h.authorizeInboxActor(t.Context(), aliasTestActor)
	var policyErr *memberSafetyPolicyError
	if !errors.As(err, &policyErr) || policyErr.temporary || policyErr.reason != "osprey_complaint_received" {
		t.Errorf("Inbox complaint hold = %v, want permanent complaint review gate", err)
	}
	rec, host, sent := submitInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "carol@comail.at", 1)
	if rec.Code != http.StatusForbidden || host.claims != 0 || sent != "" {
		t.Errorf("Inbox send: status=%d claims=%d SMTP=%q, want rejection before claim", rec.Code, host.claims, sent)
	}
	// Queued Inbox alias mail is held, not failed, so it can go out after review.
	queued := &relay.QueueEntry{
		MemberDID: aliasTestActor, SenderDomain: aliasTestDomain,
		To: relay.NewRecipientFromEmail("bob@example.test"), Data: []byte(minimalRFC5322(aliasTestDomain)),
	}
	if result := rig.h.queue.DeliverInboxAliasPDS(t.Context(), queued); result.Status != relay.DeliveryStatusAuthorizationDeferred {
		t.Errorf("Inbox alias release = %s, want held as authorization deferred", result.Status)
	}

	mwd, err := rig.h.Lookup(t.Context(), aliasTestActor)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	from, to := "member@"+aliasTestDomain, "bob@example.test"
	if err := rig.h.Check(t.Context(), member, from, to); err != nil {
		t.Fatalf("Builders Check with complaint = %v", err)
	}
	if _, err := rig.h.AcceptWithOutcomes(t.Context(), member, from, []string{to}, []byte("Subject: hi\r\n\r\nhello\r\n")); err != nil {
		t.Fatalf("Builders acceptance with complaint = %v", err)
	}

	active.Store(false)
	if err := rig.h.authorizeInboxActor(t.Context(), aliasTestActor); err != nil {
		t.Fatalf("Inbox authorization after operator clears complaint = %v", err)
	}
	if result := rig.h.queue.DeliverInboxAliasPDS(t.Context(), queued); result.Status == relay.DeliveryStatusAuthorizationDeferred || result.Status == relay.DeliveryStatusAuthorizationBlocked {
		t.Errorf("held alias release after clear = %s, want release authorized", result.Status)
	}
	status, sent := sendInboxPDS(t, rig, aliasTestActor, "cleared@comail.at", "cleared@comail.at")
	if status != "accepted" || sent == "" {
		t.Fatalf("cleared Inbox send: status=%s SMTP=%q", status, sent)
	}
}

func TestContentSprayBlocksHostedInboxSend(t *testing.T) {
	rig := newInboxAliasRig(t)
	client := &http.Client{Transport: stubRoundTripper{fn: func(r *http.Request) *http.Response {
		body := `{"labels":{}}`
		if r.URL.Query().Get("entity_id") == aliasTestActor {
			body = `{"labels":{"content_spray_extreme":{"status":1}}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
	}}}
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer("http://osprey.invalid", client)
	rec, host, sent := submitInboxPDSAttempt(t, rig, aliasTestActor, "carol@comail.at", "carol@comail.at", 1)
	if rec.Code != http.StatusForbidden || host.claims != 0 || sent != "" {
		t.Fatalf("content spray Inbox send: status=%d claims=%d SMTP=%q", rec.Code, host.claims, sent)
	}
}

func TestContentSprayBuildersSubmission(t *testing.T) {
	for _, class := range []string{relaystore.AccountClassStandard, relaystore.AccountClassEnterprise} {
		t.Run(class, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), rig.store, rig.did, class, "test-operator", "test", "test traffic policy"); err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: stubRoundTripper{fn: func(*http.Request) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"labels":{"content_spray_extreme":{"status":1}}}`))}
			}}}
			rig.h.ospreyEnforcer = relay.NewOspreyEnforcer("http://osprey.invalid", client)
			mwd, err := rig.h.Lookup(t.Context(), rig.did)
			if err != nil {
				t.Fatal(err)
			}
			member := buildSendAuthMember(mwd, &mwd.Domains[0])
			from, to := "member@"+rig.domain, "bob@example.test"
			checkErr := rig.h.Check(t.Context(), member, from, to)
			_, acceptErr := rig.h.AcceptWithOutcomes(t.Context(), member, from, []string{to}, []byte("Subject: hi\r\n\r\nhello\r\n"))
			if class == relaystore.AccountClassEnterprise {
				if checkErr != nil || acceptErr != nil {
					t.Fatalf("enterprise send: Check=%v Accept=%v", checkErr, acceptErr)
				}
			} else if smtpCode(checkErr) != 550 || smtpCode(acceptErr) != 550 || rig.h.queue.Depth() != 0 {
				t.Fatalf("standard send: Check=%v Accept=%v queue=%d", checkErr, acceptErr, rig.h.queue.Depth())
			}
		})
	}
}
