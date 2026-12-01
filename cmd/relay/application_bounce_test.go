// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestApplicationBounce_SubmissionReturnsFailureToOriginalAddress(t *testing.T) {
	featureflags.Init(featureflags.Features{featureflags.ApplicationBounces: true})
	t.Cleanup(func() { featureflags.Init(nil) })
	rig := newSendAPITestRig(t).withPipeline(t)
	reports := make(chan string, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		reports <- r.Form.Get("email")
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	endpoint := &relaystore.InboundWebhookEndpoint{OwnerDID: rig.did, URL: receiver.URL, PayloadMode: relaystore.InboundPayloadModeForm}
	endpointID, _, err := rig.store.CreateInboundWebhookEndpoint(t.Context(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	_, err = relaystoretest.CreateInboundRoute(t.Context(), rig.store, &relaystore.InboundRoute{OwnerDID: rig.did, MatchDomain: rig.domain, MatchLocalpart: "*", WebhookEndpointID: endpointID})
	if err != nil {
		t.Fatal(err)
	}
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	returnPath := "replies+verp-0123456789abcdef0123456789abcdef@" + rig.domain
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, returnPath, []string{"failed@example.test", "healthy@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if err != nil || len(outcomes) != 2 || outcomes[0].Err != nil || outcomes[1].Err != nil {
		t.Fatalf("submission: %+v %v", outcomes, err)
	}
	h := &deliveryResultHandler{store: rig.store, metrics: rig.h.metrics, ospreyEmitter: &osprey.Emitter{}, bounceProcessor: relay.NewBounceProcessor(rig.store, relay.DefaultBounceConfig())}
	h.Handle(relay.DeliveryResult{EntryID: outcomes[1].MsgID, MemberDID: rig.did, Recipient: "healthy@example.test", Status: "sent", SMTPCode: 250})
	for range 2 {
		h.Handle(relay.DeliveryResult{EntryID: outcomes[0].MsgID, MemberDID: rig.did, Recipient: "failed@example.test", Status: "bounced", SMTPCode: 550, Error: "550 5.1.1 User unknown"})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	worker := relay.NewInboundWebhookWorker(relay.InboundWebhookWorkerConfig{Store: rig.store, Tick: 10 * time.Millisecond, AllowPrivateNet: true})
	finished := make(chan struct{})
	go func() { defer close(finished); worker.Run(ctx) }()
	defer func() { cancel(); <-finished }()
	select {
	case raw := <-reports:
		dsn := relay.ParseDSN([]byte(raw))
		if dsn == nil || dsn.OriginalRecipient != "failed@example.test" || dsn.BounceType != "hard" || dsn.Action != "failed" {
			t.Fatalf("invalid report: %q", raw)
		}
		if !strings.Contains(raw, "To: "+returnPath+"\r\n") {
			t.Fatal("lost Discourse bounce key")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Comail recorded the bounce but never informed the application")
	}
	select {
	case <-reports:
		t.Fatal("duplicate delivery result generated another bounce report")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestApplicationBounce_SubmissionRequiresDefaultOffDIDControl(t *testing.T) {
	for _, mode := range []string{"default-off", "dedicated-off", "only-dedicated", "both-on", "targeted-DID", "wrong-DID"} {
		t.Run(mode, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			features := featureflags.Features{}
			switch mode {
			case "dedicated-off":
				features[featureflags.ApplicationBounces] = false
			case "only-dedicated":
				features = featureflags.Features{featureflags.ApplicationBounces: true}
			case "both-on":
				features[featureflags.ApplicationBounces] = true
			case "targeted-DID":
				t.Setenv("ATMOS_FEATURE_APPLICATION_BOUNCES_DIDS", rig.did)
			case "wrong-DID":
				t.Setenv("ATMOS_FEATURE_APPLICATION_BOUNCES_DIDS", "did:plc:other")
			}
			featureflags.Init(features)
			t.Cleanup(func() { featureflags.Init(nil) })
			eid, _, err := rig.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: rig.did, URL: "https://forum.test/admin/email/handle_mail"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := relaystoretest.CreateInboundRoute(t.Context(), rig.store, &relaystore.InboundRoute{OwnerDID: rig.did, MatchDomain: rig.domain, MatchLocalpart: "*", WebhookEndpointID: eid}); err != nil {
				t.Fatal(err)
			}
			mwd, err := rig.h.Lookup(t.Context(), rig.did)
			if err != nil {
				t.Fatal(err)
			}
			from := "replies+verp-0123456789abcdef0123456789abcdef@" + rig.domain
			outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), buildSendAuthMember(mwd, &mwd.Domains[0]), from, []string{"failed@example.test"}, []byte(minimalRFC5322(rig.domain)))
			if err != nil || len(outcomes) != 1 || outcomes[0].Err != nil {
				t.Fatalf("ordinary send rejected: %+v %v", outcomes, err)
			}
			msg, err := rig.store.GetMessage(t.Context(), outcomes[0].MsgID)
			if err != nil {
				t.Fatal(err)
			}
			matched, err := rig.store.RecordApplicationDSN(t.Context(), rig.did, msg.ToAddr, msg.MessageID, "5.1.1", "synthetic failure")
			want := mode == "both-on" || mode == "only-dedicated" || mode == "targeted-DID"
			if err != nil || matched != want {
				t.Fatalf("application target=%t want=%t err=%v", matched, want, err)
			}
		})
	}
}
