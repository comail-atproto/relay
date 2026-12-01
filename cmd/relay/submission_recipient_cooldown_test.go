// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/emersion/go-smtp"
)

func TestSubmission_RepeatedSoftFailuresCoolOnlyTheirRecipient(t *testing.T) {
	for _, smtpBatch := range []bool{false, true} {
		t.Run(fmt.Sprintf("SMTP=%t", smtpBatch), func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			mwd, err := rig.h.Lookup(t.Context(), rig.did)
			if err != nil {
				t.Fatal(err)
			}
			member := buildSendAuthMember(mwd, &mwd.Domains[0])
			const cooling = "cooling@example.test"
			for i := range 3 {
				_, err := rig.store.InsertFeedbackEvent(t.Context(), &relaystore.FeedbackEvent{
					MemberDID: rig.did, Recipient: cooling, EventType: "bounce_soft",
					MessageID: fmt.Sprintf("<cooldown-%d@test>", i), CreatedAt: time.Now().UTC().Add(-time.Duration(i+1) * time.Hour),
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if smtpBatch {
				err := rig.h.Accept(t.Context(), member, "alice@"+rig.domain,
					[]string{"healthy@example.test", cooling}, []byte(minimalRFC5322(rig.domain)))
				var smtpErr *smtp.SMTPError
				if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
					t.Fatalf("SMTP DATA accepted a newly cooling recipient: %v", err)
				}
				if rig.h.queue.Depth() != 0 {
					t.Fatal("SMTP batch queued mail before returning 451")
				}
				return
			}
			outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
				[]string{"healthy@example.test", cooling}, []byte(minimalRFC5322(rig.domain)))
			if err != nil {
				t.Fatal(err)
			}
			if len(outcomes) != 2 || rig.h.queue.Depth() != 1 {
				t.Fatalf("outcomes=%+v queue=%d, want one accepted and one deferred", outcomes, rig.h.queue.Depth())
			}
			for _, result := range outcomes {
				if result.Recipient == cooling {
					var smtpErr *smtp.SMTPError
					if !errors.As(result.Err, &smtpErr) || smtpErr.Code != 451 {
						t.Fatalf("cooling outcome: %+v", result)
					}
				} else if result.Err != nil {
					t.Fatalf("healthy outcome: %+v", result)
				}
			}
		})
	}
}

func TestSendAPI_CoolingOnlyRecipientReturnsServiceUnavailable(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	for i := range 3 {
		if _, err := rig.store.InsertFeedbackEvent(t.Context(), &relaystore.FeedbackEvent{
			MemberDID: rig.did, Recipient: "cooling@example.test", EventType: "bounce_soft",
			MessageID: fmt.Sprintf("<temporary-%d@test>", i), CreatedAt: time.Now().UTC().Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"from":"alice@` + rig.domain + `","to":"cooling@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "retry after") {
		t.Fatalf("cooling-only request = %d %s, want 503 with retry guidance", rec.Code, rec.Body.String())
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatal("cooling-only request queued mail")
	}
}
