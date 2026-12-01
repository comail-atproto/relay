// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/emersion/go-smtp"
)

func TestApplicationBounce_PersistenceFailurePrecedesRecipientSideEffects(t *testing.T) {
	for _, earlier := range []string{"bounce", "forward", "enqueue", "all"} {
		t.Run(earlier, func(t *testing.T) {
			const did = "did:plc:app"
			signer := NewVERPSigner([]byte("test persisted signer key"))
			bounces, enqueued, applicationCalls := 0, 0, 0
			forwarder := &recordingForwarder{}
			srv := NewInboundServer(InboundConfig{Domain: "relay.test"}, func(context.Context, string, string, string, string, string) { bounces++ }, func(_ context.Context, hash string) (string, bool) {
				return did, hash == MemberHashFromDID(did)
			})
			srv.SetVERPSigner(signer)
			srv.SetReplyForwarding(nil, forwarder, nil)
			srv.SetWebhookEnqueuer(func(context.Context, int64, int64, []byte, string, string, string) error {
				enqueued++
				return nil
			})
			unavailable := true
			srv.SetApplicationBounceHandler(func(context.Context, string, *DSNReport) error {
				applicationCalls++
				if bounces != 0 || enqueued != 0 || len(forwarder.callsSnapshot()) != 0 {
					t.Error("fallible application persistence ran after recipient side effects")
				}
				if unavailable {
					return errors.New("store unavailable")
				}
				return nil
			})
			var rcpts []inboundRcpt
			if earlier == "bounce" || earlier == "all" {
				// This signed recipient has no matching application message.
				// Normal bounce handling must still run.
				rcpts = append(rcpts, inboundRcpt{addr: signer.ReturnPath(did, "other@recipient.test", "relay.test"), class: rcptVERPBounce})
			}
			if earlier == "forward" || earlier == "all" {
				rcpts = append(rcpts, inboundRcpt{addr: "reply@inbound.test", class: rcptReply, forwardTo: "inbox@example.test"})
			}
			if earlier == "enqueue" || earlier == "all" {
				rcpts = append(rcpts, inboundRcpt{addr: "hook@inbound.test", class: rcptWebhookEnqueue, webhookEndpointID: 1, aliasID: 2})
			}
			rcpts = append(rcpts, inboundRcpt{addr: signer.ReturnPath(did, "alice@recipient.test", "relay.test"), class: rcptVERPBounce})
			raw, err := BuildApplicationBounce(applicationReportFixture(), "relay.test")
			if err != nil {
				t.Fatal(err)
			}
			sess := &inboundSession{server: srv, from: "mailer-daemon@recipient.test", rcpts: rcpts}
			err = sess.Data(strings.NewReader(string(raw)))
			var smtpErr *smtp.SMTPError
			if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
				t.Fatalf("persistence failure lost SMTP retry: %v", err)
			}
			if bounces != 0 || enqueued != 0 || len(forwarder.callsSnapshot()) != 0 {
				t.Errorf("failed transaction had side effects: bounces=%d forwards=%d enqueued=%d", bounces, len(forwarder.callsSnapshot()), enqueued)
			}
			unavailable = false
			if err := sess.Data(strings.NewReader(string(raw))); err != nil {
				t.Fatal(err)
			}
			wantBounces, wantForwards, wantEnqueued := 1, 0, 0
			if earlier == "bounce" || earlier == "all" {
				wantBounces++
			}
			if earlier == "forward" || earlier == "all" {
				wantForwards = 1
			}
			if earlier == "enqueue" || earlier == "all" {
				wantEnqueued = 1
			}
			if applicationCalls != 2 || bounces != wantBounces || enqueued != wantEnqueued || len(forwarder.callsSnapshot()) != wantForwards {
				t.Fatalf("retry replayed side effects: application=%d bounces=%d forwards=%d enqueued=%d", applicationCalls, bounces, len(forwarder.callsSnapshot()), enqueued)
			}
		})
	}
}

func TestApplicationBounce_PreflightRetryPreservesDurableFeedback(t *testing.T) {
	env := newInboundWebhookWorkerTestEnv(t)
	signer := NewVERPSigner([]byte("test persisted signer key"))
	const first = "did:plc:first"
	const second = "did:plc:second"
	for _, did := range []string{first, second} {
		if err := relaystoretest.InsertMember(t.Context(), env.store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		eid, _, err := env.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: "https://forum.test/admin/email/handle_mail"})
		if err != nil {
			t.Fatal(err)
		}
		rid, err := relaystoretest.CreateInboundRoute(t.Context(), env.store, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: did[len("did:plc:"):] + ".test", MatchLocalpart: "*", WebhookEndpointID: eid})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.store.InsertMessageWithBounceRoute(t.Context(), &relaystore.Message{MemberDID: did, FromAddr: "replies@" + did[len("did:plc:"):] + ".test", ToAddr: "alice@recipient.test", MessageID: "<original@forum.test>", Status: relaystore.MsgSent, CreatedAt: time.Now()}, rid); err != nil {
			t.Fatal(err)
		}
	}
	globalCalls := 0
	srv := NewInboundServer(InboundConfig{Domain: "relay.test"}, func(context.Context, string, string, string, string, string) { globalCalls++ }, func(_ context.Context, hash string) (string, bool) {
		for _, did := range []string{first, second} {
			if hash == MemberHashFromDID(did) {
				return did, true
			}
		}
		return "", false
	})
	srv.SetVERPSigner(signer)
	unavailable := true
	calls := map[string]int{}
	srv.SetApplicationBounceHandler(func(ctx context.Context, did string, report *DSNReport) error {
		calls[did]++
		if globalCalls != 0 {
			t.Error("application persistence called after global bounce effects")
		}
		if did == second && unavailable {
			return errors.New("store unavailable")
		}
		matched, err := env.store.RecordApplicationDSN(ctx, did, report.OriginalRecipient, report.OriginalMessageID, report.Status, report.DiagCode)
		if err == nil && !matched {
			t.Error("lost member/recipient/message-bound feedback")
		}
		return err
	})
	raw, err := BuildApplicationBounce(applicationReportFixture(), "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	sess := &inboundSession{server: srv, rcpts: []inboundRcpt{{addr: signer.ReturnPath(first, "alice@recipient.test", "relay.test"), class: rcptVERPBounce}, {addr: signer.ReturnPath(second, "alice@recipient.test", "relay.test"), class: rcptVERPBounce}}}
	err = sess.Data(strings.NewReader(string(raw)))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("persistence failure lost SMTP retry: %v", err)
	}
	reports, err := env.store.PendingApplicationBounces(t.Context(), 10)
	if err != nil || len(reports) != 1 || reports[0].MemberDID != first {
		t.Fatalf("first durable report missing: %+v %v", reports, err)
	}
	firstFailedAt := reports[0].FailedAt
	if globalCalls != 0 {
		t.Errorf("failed preflight counted %d global bounces", globalCalls)
	}
	unavailable = false
	if err := sess.Data(strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	reports, err = env.store.PendingApplicationBounces(t.Context(), 10)
	if err != nil || len(reports) != 2 || globalCalls != 2 || calls[first] != 2 || calls[second] != 2 {
		t.Fatalf("retry lost feedback or replayed counters: reports=%d global=%d calls=%v err=%v", len(reports), globalCalls, calls, err)
	}
	for _, report := range reports {
		if report.MemberDID == first && !report.FailedAt.Equal(firstFailedAt) {
			t.Error("retry rewrote first durable failure")
		}
		payload, err := BuildApplicationBounce(report, "relay.test")
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := env.store.EnqueueApplicationBounce(t.Context(), report, payload); err != nil {
				t.Fatal(err)
			}
		}
	}
	queued, err := env.store.DueInboundWebhookDeliveries(t.Context(), time.Now().UTC().Add(time.Minute), 10)
	if err != nil || len(queued) != 2 {
		t.Fatalf("durable feedback duplicated or lost: queued=%d err=%v", len(queued), err)
	}
}

func TestApplicationBounce_PreflightPreservesReservedAndUnknownTokenGuards(t *testing.T) {
	for _, kind := range []string{"alias", "canary", "unknown-member", "no-signer"} {
		t.Run(kind, func(t *testing.T) {
			const did = "did:plc:app"
			signer := NewVERPSigner([]byte("test persisted signer key"))
			srv := NewInboundServer(InboundConfig{Domain: "relay.test"}, nil, func(context.Context, string) (string, bool) {
				if kind == "alias" || kind == "canary" {
					t.Error("reserved token reached member lookup")
				}
				return "", false
			})
			srv.SetVERPSigner(signer)
			srv.SetApplicationBounceHandler(func(context.Context, string, *DSNReport) error {
				t.Error("unbound token reached application persistence")
				return errors.New("must not run")
			})
			addr := signer.ReturnPath(did, "alice@recipient.test", "relay.test")
			switch kind {
			case "alias":
				addr = signer.AliasReturnPath(42, "relay.test")
			case "canary":
				addr = signer.CanaryReturnPath("relay.test")
			case "no-signer":
				srv.SetVERPSigner(nil)
			}
			raw, err := BuildApplicationBounce(applicationReportFixture(), "relay.test")
			if err != nil {
				t.Fatal(err)
			}
			sess := &inboundSession{server: srv, rcpts: []inboundRcpt{{addr: addr, class: rcptVERPBounce}}}
			if err := sess.Data(strings.NewReader(string(raw))); err != nil {
				t.Fatal(err)
			}
		})
	}
}
