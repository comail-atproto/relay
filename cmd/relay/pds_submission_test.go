// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func (h *submissionHandler) acceptPDSWithOutcomes(ctx context.Context, member *relay.AuthMember, from string, to []string, data []byte, deliver func(context.Context, *relay.QueueEntry) relay.DeliveryResult) ([]relay.DeliveryResult, error) {
	return h.acceptPDSWithAccounting(ctx, member, from, to, data, deliver, nil)
}

func TestPDSSubmissionUsesExistingSigningWithoutSpool(t *testing.T) {
	rig := newRFC8058TestRig(t)
	member := lookupAuthMember(t, rig.sendAPITestRig)
	var delivered int
	message := "Bcc: hidden@example.test\r\n" + minimalRFC5322(rig.domain)
	results, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"bob@example.test"}, []byte(message), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		delivered++
		if !strings.Contains(string(entry.Data), "DKIM-Signature:") || entry.MemberDID != member.DID || entry.To.Email != "bob@example.test" {
			t.Errorf("delivery lost signing or identity")
		}
		if strings.Contains(string(entry.Data), "Bcc:") {
			t.Error("blind recipient header reached delivery")
		}
		return relay.DeliveryResult{Status: "sent", SMTPCode: 250}
	})
	if err != nil || delivered != 1 || len(results) != 1 || results[0].Status != "sent" {
		t.Fatalf("results=%+v delivered=%d err=%v", results, delivered, err)
	}
	if entries := rig.spooledEntries(t); len(entries) != 0 {
		t.Fatalf("PDS message was spooled: %d", len(entries))
	}
}

func TestPDSSubmissionReportsSuppressedRecipient(t *testing.T) {
	rig := newRFC8058TestRig(t)
	member := lookupAuthMember(t, rig.sendAPITestRig)
	if err := rig.store.InsertSuppression(t.Context(), rig.did, "blocked@example.test", relaystore.SuppressionSourceUnsubscribePost); err != nil {
		t.Fatal(err)
	}
	results, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"blocked@example.test", "bob@example.test"}, []byte(minimalRFC5322(rig.domain)), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		return relay.DeliveryResult{Recipient: entry.To.Email, Status: "sent", SMTPCode: 250}
	})
	if err != nil || len(results) != 2 || results[0].Recipient != "blocked@example.test" || results[0].Status != "failed" || results[1].Status != "sent" {
		t.Fatalf("results=%+v err=%v", results, err)
	}
}

func TestPDSSubmissionRejectsForeignFromHeader(t *testing.T) {
	rig := newRFC8058TestRig(t)
	member := lookupAuthMember(t, rig.sendAPITestRig)
	called := false
	_, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"bob@example.test"}, []byte("From: attacker@elsewhere.test\r\n\r\nbody"), func(context.Context, *relay.QueueEntry) relay.DeliveryResult {
		called = true
		return relay.DeliveryResult{Status: "sent"}
	})
	if err == nil || called {
		t.Fatal("foreign From header reached delivery")
	}
}

func TestPDSSubmissionRequiresInboxServiceToken(t *testing.T) {
	rig := newSendAPITestRig(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	claims := xrpcClaims("pds-auth-1")
	claims["lxm"] = pdsSubmissionMethod
	token := mintXRPCToken(t, key, claims)
	req := httptest.NewRequest("POST", "/internal/pds-submission", nil)
	req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
	req.Header.Set("X-Comail-Inbox-Plan", "pro")
	req.Header.Set("X-Comail-Inbox-Send-Reasons", "1")
	if err := rig.h.authenticatePDSRequest(req); err == nil {
		t.Fatal("Inbox hints bypassed service authentication")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if err := rig.h.authenticatePDSRequest(req); err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if err := rig.h.authenticatePDSRequest(req); err == nil {
		t.Fatal("replayed token accepted")
	}
	claims["jti"] = "pds-auth-2"
	rig.h.pdsInboxIssuer = "did:web:wrong.example"
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	if err := rig.h.authenticatePDSRequest(req); err == nil {
		t.Fatal("wrong issuer accepted")
	}
	claims["jti"] = "pds-auth-3"
	claims["exp"] = time.Now().Add(-time.Hour).Unix()
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	if err := rig.h.authenticatePDSRequest(req); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestPDSDeliveryRemovesBlindHeadersAndRejectsMalformed(t *testing.T) {
	raw := []byte("From: a@example.test\r\nBcc: hidden@example.test\r\n\tother@example.test\r\nResent-Bcc: last@example.test\r\nSubject: test\r\n\r\nbody\r\n")
	got, err := pdsSMTPMessage(raw)
	if err != nil || string(got) != "From: a@example.test\r\nSubject: test\r\n\r\nbody\r\n" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	for _, bad := range []string{"From: a@example.test\r\nBcc : hidden@example.test\r\n\r\nbody", "From: a@example.test\nBcc: hidden@example.test\n\nbody", "From: a@example.test\r\nBcc: hidden@example.test\r\nDKIM-Signature: x\r\n\r\nbody"} {
		if _, err := pdsSMTPMessage([]byte(bad)); err == nil {
			t.Errorf("accepted invalid or signed message %q", bad)
		}
	}
}

func TestPDSOutcomeKeepsUncertainDeliveryAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		input  relay.DeliveryResult
		status string
		code   int
	}{
		{relay.DeliveryResult{Status: "sent", SMTPCode: 250}, "accepted", 250},
		{relay.DeliveryResult{Status: "bounced", SMTPCode: 550}, "rejected", 550},
		{relay.DeliveryResult{Status: "deferred", SMTPCode: 451}, "retry", 451},
		{relay.DeliveryResult{Status: relay.DeliveryStatusUncertain}, "ambiguous", 0},
		{relay.DeliveryResult{Status: relay.DeliveryStatusProviderHeld}, "retry", 0},
		{relay.DeliveryResult{Status: relay.DeliveryStatusAuthorizationBlocked}, "failed", 0},
		{relay.DeliveryResult{Status: "unexpected"}, "ambiguous", 0},
	} {
		got := pdsDeliveryOutcome("bob@example.test", tc.input)
		if got.Recipient != "bob@example.test" || got.Status != tc.status || got.SMTPCode != tc.code {
			t.Errorf("input=%+v got=%+v", tc.input, got)
		}
	}
}

func TestPDSSubmissionRejectsActorMismatchBeforeClaim(t *testing.T) {
	rig := newSendAPITestRig(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{}
	rig.h.pdsHost = host
	claims := xrpcClaims("pds-invalid-actor")
	claims["lxm"] = pdsSubmissionMethod
	req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(`{"actorDid":"not-a-did","operationId":"op","requestDigest":"digest","targetDigest":"sha256-wrong","attempt":1,"recipients":["bob@example.test"]}`))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSubmission(rec, req)
	if rec.Code != http.StatusBadRequest || host.claims != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d claims=%d cache=%q", rec.Code, host.claims, rec.Header().Get("Cache-Control"))
	}
}

func TestPDSSubmissionRejectsUnknownActorBeforeClaim(t *testing.T) {
	rig := newSendAPITestRig(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{}
	rig.h.pdsHost = host
	claims := xrpcClaims("pds-unknown-actor")
	claims["lxm"] = pdsSubmissionMethod
	req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(`{"actorDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","operationId":"op","requestDigest":"digest","targetDigest":"sha256-wrong","attempt":1,"recipients":["bob@example.test"]}`))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSubmission(rec, req)
	if rec.Code != http.StatusForbidden || host.claims != 0 {
		t.Fatalf("status=%d claims=%d", rec.Code, host.claims)
	}
}

func TestPDSSubmissionConfigurationIsDisabledUntilComplete(t *testing.T) {
	h := &submissionHandler{}
	if err := h.configurePDSSubmission(&RelayConfig{}); err != nil || h.pdsHost != nil {
		t.Fatalf("unconfigured PDS should stay disabled: %v", err)
	}
	if err := h.configurePDSSubmission(&RelayConfig{PDSInboxIssuer: xrpcTestAppDID}); err == nil {
		t.Fatal("accepted incomplete PDS configuration")
	}
}

func TestPDSSubmissionDeliversClaimedMessageWithoutSpooling(t *testing.T) {
	for _, domain := range []string{"send.example.test", "comail.at"} {
		t.Run(domain, func(t *testing.T) { checkPDSDeliveryWithoutSpooling(t, domain, "") })
	}
}

func TestPDSHostedDeliveryWithoutRelayMembership(t *testing.T) {
	checkPDSDeliveryWithoutSpooling(t, "comail.at", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
}

func checkPDSDeliveryWithoutSpooling(t *testing.T, domain, actor string) {
	t.Helper()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := &rfc8058TestRig{sendAPITestRig: newSendAPITestRigWithStore(t, store).withPipeline(t), spool: relay.NewSpool(t.TempDir())}
	if actor == "" {
		actor = rig.did
	} else {
		rig.h.cfg.PDSHostedDomainOwner = rig.did
		if err := store.EnableInboxDeliverySenders(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if domain == "comail.at" {
		signing, err := store.GetMemberDomain(t.Context(), rig.domain)
		if err != nil {
			t.Fatal(err)
		}
		signing.Domain = domain
		if err := relaystoretest.InsertMemberDomain(t.Context(), store, signing); err != nil {
			t.Fatal(err)
		}
		// Exhaust the ordinary product budget before the hosted send.
		now := time.Now().UTC()
		if err := store.CheckAndIncrementSendRates(t.Context(), rig.did, domain, 1000, 1000, 1000, 1000, 1000, now); err != nil {
			t.Fatal(err)
		}
	}
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{OperationID: "op", Sender: "alice@" + domain, DSNNotify: []string{"failure"}}}, raw: []byte("Bcc: hidden@example.test\r\n" + minimalRFC5322(domain))}
	rig.h.pdsHost = host
	var data strings.Builder
	dial := func(context.Context, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			fmt.Fprint(server, "220 mx.example.test ESMTP\r\n")
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					fmt.Fprint(server, "250-mx.example.test\r\n250 DSN\r\n")
				case strings.HasPrefix(line, "MAIL FROM:"):
					fmt.Fprint(server, "250 ok\r\n")
				case strings.HasPrefix(line, "RCPT TO:"):
					if !strings.Contains(line, "NOTIFY=FAILURE") {
						t.Error("missing DSN")
					}
					fmt.Fprint(server, "250 ok\r\n")
				case line == "DATA\r\n":
					fmt.Fprint(server, "354 go\r\n")
					for {
						line, err = r.ReadString('\n')
						if err != nil {
							return
						}
						if line == ".\r\n" {
							break
						}
						data.WriteString(line)
					}
					fmt.Fprint(server, "250 ok\r\n")
					return
				default:
					return
				}
			}
		}()
		return client, nil
	}
	q := relay.NewQueue(nil, relay.QueueConfig{RelayDomain: "relay.example.test", ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})), LookupMX: func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil }, DialMX: dial})
	q.SetSpool(rig.spool)
	rig.h.queue = q
	send := func(did, operation, mailbox, sender, recipient, want string) {
		t.Helper()
		data.Reset()
		host.state.Intent.OperationID = operation
		host.state.Intent.Sender = sender
		host.raw = []byte("Message-ID: <" + operation + "@example.test>\r\nBcc: hidden@example.test\r\n" + strings.NewReplacer("alice@"+domain, sender, "bob@example.test", recipient).Replace(minimalRFC5322(domain)))
		claims := xrpcClaims("pds-" + operation)
		claims["lxm"] = pdsSubmissionMethod
		body := fmt.Sprintf(`{"actorDid":%q,"operationId":%q,"requestDigest":"digest","targetDigest":%q,"attempt":1,"recipients":[%q]}`, did, operation, pdsTargetDigest(pdsTarget{RepoDID: did}), recipient)
		req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(body))
		if domain == "comail.at" {
			req.Header.Set("X-Comail-Inbox-Mailbox", mailbox)
		}
		req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
		rec := httptest.NewRecorder()
		before := host.writes
		rig.h.HandlePDSSubmission(rec, req)
		if rec.Code != http.StatusOK || host.writes != before+1 || len(host.last) != 1 || host.last[0].Status != want {
			t.Fatalf("status=%d body=%s host=%+v", rec.Code, rec.Body.String(), host)
		}
		if want == "accepted" {
			if strings.Contains(data.String(), "Bcc:") || !strings.Contains(data.String(), "DKIM-Signature:") || !strings.Contains(data.String(), "From: "+sender) {
				t.Fatal("message was not safely signed for this sender")
			}
		} else if data.Len() != 0 {
			t.Fatal("rejected message reached SMTP")
		}
	}
	first := "alice@" + domain
	send(actor, "first", first, first, "bob@example.test", "accepted")
	if host.claims != 1 || host.reads != 1 {
		t.Fatal("unexpected claim or read count")
	}
	if actor != rig.did {
		const second = "did:plc:cccccccccccccccccccccccc"
		if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: second, Status: relaystore.StatusNoDomain}); err != nil {
			t.Fatal(err)
		}
		send(second, "second", "carol@comail.at", "carol@comail.at", "dave@example.test", "accepted")
		send(second, "wrong-from", "carol@comail.at", first, "bob@example.test", "failed")
		for did, recipient := range map[string]string{actor: "bob@example.test", second: "dave@example.test", rig.did: ""} {
			rows, err := store.ListSentEmailsForMember(t.Context(), did, relaystore.SentEmailsFilter{}, 10, 0)
			if err != nil {
				t.Fatal(err)
			}
			if recipient == "" {
				if len(rows) != 0 {
					t.Fatal("domain owner saw mailbox delivery history")
				}
				continue
			}
			// Inbox senders keep keyed history, including Relay members.
			if len(rows) != 1 || rows[0].ToAddr == recipient || !strings.HasPrefix(rows[0].ToAddr, "hmac:v1:") {
				t.Fatalf("wrong delivery history for %s", did)
			}
			member, err := rig.h.Lookup(t.Context(), did)
			if err != nil || (member != nil) != (did == second) {
				t.Fatalf("unexpected Relay membership for %s: %v", did, err)
			}
		}
		messageID := "<first@example.test>"
		for i := range 3 {
			id := messageID
			if i > 0 {
				id = fmt.Sprintf("<soft-%d@example.test>", i)
			}
			if err := relay.NewBounceProcessor(store, relay.DefaultBounceConfig()).RecordSoftBounceForMessage(t.Context(), actor, id, "bob@example.test", "try again"); err != nil {
				t.Fatal(err)
			}
		}
		until, err := store.RecipientSoftBounceCooldown(t.Context(), actor, "bob@example.test", time.Now().UTC())
		if err != nil || until.IsZero() {
			t.Fatalf("hosted bounce did not cool down recipient: %v", err)
		}
		claimed, matched, changed, err := store.ProcessFBLReport(t.Context(), actor, domain, messageID, "bob@example.test", "", "abuse", "")
		if err != nil || !claimed || !matched || !changed {
			t.Fatalf("hosted complaint: claimed=%v matched=%v changed=%v err=%v", claimed, matched, changed, err)
		}
		if suppressed, err := store.IsSuppressed(t.Context(), actor, "bob@example.test"); err != nil || !suppressed {
			t.Fatalf("hosted complaint did not suppress recipient: %v", err)
		}
		rows, err := store.SQLDB().QueryContext(t.Context(), `SELECT from_addr || ' ' || to_addr || ' ' || message_id FROM messages WHERE member_did = ?
			UNION ALL SELECT recipient || ' ' || message_id || ' ' || details FROM feedback_events WHERE member_did = ?
			UNION ALL SELECT recipient_addr FROM suppressions WHERE member_did = ?`, actor, actor, actor)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{first, "bob@example.test", messageID} {
				if strings.Contains(value, private) {
					t.Errorf("hosted delivery retained readable metadata: %q", value)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if err := store.SetMemberMailHold(t.Context(), actor, relaystore.MailHoldSentinel, "test"); err != nil {
			t.Fatal(err)
		}
		result := q.DeliverInboxPDS(t.Context(), &relay.QueueEntry{MemberDID: actor, SenderDomain: domain})
		if result.Status != relay.DeliveryStatusAuthorizationBlocked {
			t.Fatalf("suspended sender at release: %s", result.Status)
		}
	}
	if entries := rig.spooledEntries(t); len(entries) != 0 {
		t.Fatal("message was spooled")
	}
}

func TestPDSCapabilitiesRequireKnownActor(t *testing.T) {
	rig := newSendAPITestRig(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{}
	rig.h.pdsHost = host
	claims := xrpcClaims("pds-capability-unknown")
	claims["lxm"] = pdsCapabilitiesMethod
	req := httptest.NewRequest("POST", "/internal/pds-submission/capabilities", strings.NewReader(`{"actorDid":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb","targetDigest":"sha256-wrong"}`))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	rec := httptest.NewRecorder()
	rig.h.HandlePDSCapabilities(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPDSSubmissionKeepsTemporaryRecipientFailureRetryable(t *testing.T) {
	rig := newRFC8058TestRig(t)
	member := lookupAuthMember(t, rig.sendAPITestRig)
	for i := range 3 {
		_, err := rig.store.InsertFeedbackEvent(t.Context(), &relaystore.FeedbackEvent{MemberDID: rig.did, Recipient: "cooling@example.test", EventType: "bounce_soft", MessageID: fmt.Sprintf("<pds-cool-%d@test>", i), CreatedAt: time.Now().Add(-time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
	}
	results, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"bob@example.test", "cooling@example.test"}, []byte(minimalRFC5322(rig.domain)), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		return relay.DeliveryResult{Recipient: entry.To.Email, Status: "sent", SMTPCode: 250}
	})
	if err != nil || len(results) != 2 || results[0].Status != "sent" || results[1].Status != "deferred" || results[1].SMTPCode != 451 {
		t.Fatalf("results=%+v err=%v", results, err)
	}
}

func TestPDSRetryReusesQuotaAndAuditMessage(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	member := lookupAuthMember(t, rig)
	recipients := []string{"bob@example.test"}
	var ids []int64
	for attempt := uint32(1); attempt <= 2; attempt++ {
		rows, err := store.PreparePDSAccounting(t.Context(), rig.did, "op-retry", attempt, recipients)
		if err != nil {
			t.Fatal(err)
		}
		accounting := &pdsAccounting{actor: rig.did, operation: "op-retry", entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
		results, err := rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
			ids = append(ids, entry.ID)
			if attempt == 1 {
				return relay.DeliveryResult{Status: "deferred", SMTPCode: 451}
			}
			return relay.DeliveryResult{Status: "sent", SMTPCode: 250}
		}, accounting)
		if err != nil || len(results) != 1 {
			t.Fatalf("attempt=%d results=%+v err=%v", attempt, results, err)
		}
	}
	count, err := store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, time.Now().UTC().Truncate(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(ids) != 2 || ids[0] == 0 || ids[0] != ids[1] {
		t.Fatalf("count=%d audit IDs=%v", count, ids)
	}
}

func TestPDSRetryFailsClosedWhenAccountingWasLost(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{OperationID: "op", Sender: "alice@" + rig.domain}}, raw: []byte(minimalRFC5322(rig.domain))}
	rig.h.pdsHost = host
	claims := xrpcClaims("pds-recovery")
	claims["lxm"] = pdsSubmissionMethod
	body := fmt.Sprintf(`{"actorDid":%q,"operationId":"op","requestDigest":"digest","targetDigest":%q,"attempt":2,"recipients":["bob@example.test"]}`, rig.did, pdsTargetDigest(pdsTarget{RepoDID: rig.did}))
	req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSubmission(rec, req)
	if rec.Code != http.StatusServiceUnavailable || host.writes != 1 || len(host.last) != 1 || host.last[0].Status != "failed" || rig.h.queue.Depth() != 0 {
		t.Fatalf("status=%d host=%+v queue=%d", rec.Code, host, rig.h.queue.Depth())
	}
	count, err := store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, time.Now().UTC().Truncate(time.Hour))
	if err != nil || count != 0 {
		t.Fatalf("rate=%d err=%v", count, err)
	}
}

func TestPDSRelayCredentialRequiresPrivateFile(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.withServiceAuth(t)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 32)), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := &RelayConfig{PDSInboxIssuer: xrpcTestAppDID, PDSSubmissionHost: "https://host.example.test", PDSSubmissionRelayTokenFile: path}
	if err := rig.h.configurePDSSubmission(cfg); err == nil {
		t.Fatal("accepted a world-readable Relay credential")
	}
}

func TestPDSQuotaRejectionBeforeDebitCanRetry(t *testing.T) {
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	member := lookupAuthMember(t, rig)
	rig.h.rateLimiter = relay.NewRateLimiter(store, relay.RateLimiterConfig{DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 1})
	if err := rig.h.rateLimiter.CheckBatchAndRecordSend(t.Context(), rig.did, rig.domain, 1, 100, 1000, 100, 1000, time.Now()); err != nil {
		t.Fatal(err)
	}
	recipients := []string{"bob@example.test"}
	rows, err := store.PreparePDSAccounting(t.Context(), rig.did, "op-quota", 1, recipients)
	if err != nil {
		t.Fatal(err)
	}
	accounting := &pdsAccounting{actor: rig.did, operation: "op-quota", entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
	_, err = rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), func(context.Context, *relay.QueueEntry) relay.DeliveryResult {
		t.Fatal("delivery reached after quota rejection")
		return relay.DeliveryResult{}
	}, accounting)
	if err == nil {
		t.Fatal("quota rejection missing")
	}
	retry, err := store.PreparePDSAccounting(t.Context(), rig.did, "op-quota", 2, recipients)
	if err != nil || retry[0].State != "uncharged" {
		t.Fatalf("retry=%+v err=%v", retry, err)
	}
	rig.h.rateLimiter = relay.NewRateLimiter(store, relay.RateLimiterConfig{DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 100})
	accounting.entries[recipients[0]] = retry[0]
	results, err := rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		return relay.DeliveryResult{Recipient: entry.To.Email, Status: "sent", SMTPCode: 250}
	}, accounting)
	if err != nil || len(results) != 1 || results[0].Status != "sent" {
		t.Fatalf("later delivery=%+v err=%v", results, err)
	}
}

func TestPDSChargeFailureRecoversAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.sqlite")
	key := relaystore.PIIKey(bytes.Repeat([]byte{7}, 32))
	store, err := relaystoretest.OpenPathWithPIIKey(t, path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	member := lookupAuthMember(t, rig)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_pds_charge BEFORE UPDATE OF state ON pds_submission_accounting WHEN NEW.state='charged' BEGIN SELECT RAISE(ABORT, 'charge write failed'); END`); err != nil {
		t.Fatal(err)
	}
	recipients := []string{"bob@example.test"}
	rows, err := store.PreparePDSAccounting(t.Context(), rig.did, "restart-charge", 1, recipients)
	if err != nil {
		t.Fatal(err)
	}
	accounting := &pdsAccounting{actor: rig.did, operation: "restart-charge", entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
	called := false
	deliver := func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		called = true
		return relay.DeliveryResult{Recipient: entry.To.Email, Status: "sent", SMTPCode: 250}
	}
	if _, err := rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), deliver, accounting); err == nil || called {
		t.Fatal("failed accounting reached SMTP or reported success")
	}
	count, err := store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, time.Now().UTC().Truncate(time.Hour))
	if err != nil || count != 0 {
		t.Errorf("failed accounting charged quota: %d %v", count, err)
	}
	if _, err := db.Exec(`DROP TRIGGER fail_pds_charge`); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := relaystoretest.OpenPathWithPIIKey(t, path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rig.h.store = reopened
	rig.h.accounts = reopened
	rig.h.rateLimiter = relay.NewRateLimiter(reopened, relay.RateLimiterConfig{GlobalPerMinute: 10000})
	rows, err = reopened.PreparePDSAccounting(t.Context(), rig.did, "restart-charge", 2, recipients)
	if err != nil || len(rows) != 1 || rows[0].State != "uncharged" {
		t.Fatalf("restart cannot retry: %+v %v", rows, err)
	}
	accounting.entries[recipients[0]] = rows[0]
	results, err := rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), deliver, accounting)
	if err != nil || !called || len(results) != 1 || results[0].Status != "sent" {
		t.Fatalf("retry: %+v %v", results, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	afterCommit, err := relaystoretest.OpenPathWithPIIKey(t, path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer afterCommit.Close()
	rows, err = afterCommit.PreparePDSAccounting(t.Context(), rig.did, "restart-charge", 3, recipients)
	if err != nil || len(rows) != 1 || rows[0].State != "charged" || rows[0].MessageID == 0 {
		t.Fatalf("committed charge lost after restart: %+v %v", rows, err)
	}
	count, err = afterCommit.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, time.Now().UTC().Truncate(time.Hour))
	if err != nil || count != 1 {
		t.Fatalf("retry charged quota %d times: %v", count, err)
	}
}

func TestPDSStagingStopsBeforeHostAccess(t *testing.T) {
	withStagingProbe(t, true, true)
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.withServiceAuth(t)
	rig.h.cfg.Environment = EnvironmentStaging
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{}
	rig.h.pdsHost = host
	for _, route := range []struct {
		path   string
		handle http.HandlerFunc
	}{{"/internal/pds-submission", rig.h.HandlePDSSubmission}, {"/internal/pds-submission/capabilities", rig.h.HandlePDSCapabilities}} {
		rec := httptest.NewRecorder()
		route.handle(rec, httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusServiceUnavailable || host.claims != 0 || host.reads != 0 || host.writes != 0 {
			t.Fatalf("staging touched PDS: status=%d host=%+v", rec.Code, host)
		}
	}
}

func TestPDSSigningRequiresTheExactMailbox(t *testing.T) {
	rig := newRFC8058TestRig(t)
	member := lookupAuthMember(t, rig.sendAPITestRig)
	first := "first@" + rig.domain
	second := "second@" + rig.domain
	for _, sender := range []string{first, second} {
		for _, header := range []string{"From", "Sender", "Resent-From", "Resent-Sender"} {
			t.Run(sender+"/"+header, func(t *testing.T) {
				other := second
				if sender == second {
					other = first
				}
				headers := "From: " + sender + "\r\n"
				if header == "From" {
					headers = "From: " + other + "\r\n"
				} else {
					headers += header + ": " + other + "\r\n"
				}
				delivered := false
				_, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, sender, []string{"recipient@example.test"}, []byte(headers+"Subject: sender check\r\n\r\nhello\r\n"), func(context.Context, *relay.QueueEntry) relay.DeliveryResult {
					delivered = true
					return relay.DeliveryResult{Status: "sent", SMTPCode: 250}
				})
				if err == nil || delivered {
					t.Fatal("signed a message attributed to another mailbox on the same domain")
				}
			})
		}
	}
}

func TestPDSInboxMailboxMustMatchSavedSender(t *testing.T) {
	for _, test := range []struct {
		sender   string
		verified []string
		hosted   bool
		allowed  bool
	}{
		{"one@comail.at", []string{"one@comail.at"}, true, true},
		{"two@comail.at", []string{"two@comail.at"}, true, true},
		{"two@comail.at", []string{"one@comail.at"}, false, false},
		{"one@comail.at", nil, false, false},
		{"one@COMAIL.AT", nil, false, false},
		{"one@comail.at", []string{"one@comail.at", "two@comail.at"}, false, false},
		{"one@example.test", []string{"one@comail.at"}, false, false},
		{"one@example.test", nil, false, true},
	} {
		hosted, err := pdsInboxSender(test.sender, test.verified)
		if (err == nil) != test.allowed || hosted != test.hosted {
			t.Errorf("sender %q with %q: hosted=%v error=%v", test.sender, test.verified, hosted, err)
		}
	}
}

func TestPDSInboxStoragePreparationLeavesDeliveryOff(t *testing.T) {
	rig := newSendAPITestRig(t)
	cfg := &RelayConfig{Environment: EnvironmentStaging, PrepareInboxDeliverySenders: true}
	incomplete := *cfg
	incomplete.PDSInboxIssuer = xrpcTestAppDID
	if err := rig.h.configurePDSSubmission(&incomplete); err == nil || rig.store.InboxDeliverySendersEnabled() {
		t.Fatal("incomplete service configuration changed the database")
	}
	if err := rig.h.configurePDSSubmission(cfg); err != nil {
		t.Fatal(err)
	}
	if rig.h.pdsHost != nil || !rig.store.InboxDeliverySendersEnabled() {
		t.Fatal("staging must prepare only the delivery store")
	}
}

// A new hosted Inbox mailbox can email a few people at once, but cannot mass send.
func TestPDSNewHostedMailboxUsesInboxWarmingLimits(t *testing.T) {
	rig := newInboxWarmingTestRig(t)
	store := rig.store
	const actor = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	mailbox, shared, err := rig.h.lookupPDSActor(t.Context(), actor, []string{"alice@comail.at"})
	if err != nil || !shared {
		t.Fatalf("hosted sender lookup: shared=%v err=%v", shared, err)
	}
	member := buildSendAuthMember(mailbox, &mailbox.Domains[0])
	if member.CreatedAt, err = store.InboxDeliverySender(t.Context(), actor); err != nil {
		t.Fatal(err)
	}
	send := func(operation string, recipients []string) error {
		t.Helper()
		rows, err := store.PreparePDSAccounting(t.Context(), actor, operation, 1, recipients)
		if err != nil {
			t.Fatal(err)
		}
		accounting := &pdsAccounting{hosted: true, sharedSigner: true, actor: actor, operation: operation, entries: map[string]relaystore.PDSAccountingEntry{}}
		for i, recipient := range recipients {
			accounting.entries[recipient] = rows[i]
		}
		_, err = rig.h.acceptPDSWithAccounting(t.Context(), member, "alice@comail.at", recipients, []byte(minimalRFC5322("comail.at")), func(_ context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
			return relay.DeliveryResult{Recipient: entry.To.Email, Status: "sent", SMTPCode: 250}
		}, accounting)
		return err
	}
	recipients := func(prefix string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%s%d@example.test", prefix, i)
		}
		return out
	}
	if err := send("three", recipients("friend", 3)); err != nil {
		t.Fatalf("new mailbox could not email three people: %v", err)
	}
	hourly, _ := relay.TierCaps(relay.DefaultInboxWarmingConfig(), relay.TierWarming)
	if err := send("rest-of-hour", recipients("more", hourly-3)); err != nil {
		t.Fatalf("new mailbox could not use its hourly limit: %v", err)
	}
	var limit *relay.RateLimitError
	if err := send("burst", recipients("burst", 1)); !errors.As(err, &limit) || limit.LimitType != "hourly" || limit.Tier != relay.TierWarming {
		t.Fatalf("new mailbox sent past its hourly warming limit: %v", err)
	}
}

func newInboxWarmingTestRig(t *testing.T) *sendAPITestRig {
	t.Helper()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	rig.h.warmingCfg = relay.DefaultWarmingConfig()
	rig.h.cfg.PDSHostedDomainOwner = rig.did
	if err := store.EnableInboxDeliverySenders(t.Context()); err != nil {
		t.Fatal(err)
	}
	signing, err := store.GetMemberDomain(t.Context(), rig.domain)
	if err != nil {
		t.Fatal(err)
	}
	// Production comail.at is long past warming; only the mailbox is new.
	signing.Domain = "comail.at"
	signing.CreatedAt = time.Now().AddDate(-1, 0, 0)
	signing.WarmStartAt = signing.CreatedAt
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, signing); err != nil {
		t.Fatal(err)
	}
	return rig
}

func TestPDSInboxPlanAndSendReasons(t *testing.T) {
	for _, tc := range []struct {
		name       string
		plans      []string
		reasons    []string
		nonHosted  bool
		ramping    bool
		warmDomain bool
		coldDomain bool
		daily      bool
		global     bool
		burst      bool
		used       int
		wantDial   bool
		wantReason bool
	}{
		{name: "free opted in", used: 20, reasons: []string{"1"}, wantReason: true},
		{name: "free daily cap", used: 100, daily: true, reasons: []string{"1"}, wantReason: true},
		{name: "free old client", used: 20},
		{name: "free invalid opt in", used: 20, reasons: []string{"true"}},
		{name: "free duplicate opt in", used: 20, reasons: []string{"1", "1"}},
		{name: "pro", used: 20, plans: []string{"pro"}, reasons: []string{"1"}, wantDial: true},
		{name: "ultimate", used: 20, plans: []string{"ultimate"}, reasons: []string{"1"}, wantDial: true},
		{name: "unknown plan", used: 20, plans: []string{"enterprise"}, reasons: []string{"1"}, wantReason: true},
		{name: "wrong plan case", used: 20, plans: []string{"Pro"}, reasons: []string{"1"}, wantReason: true},
		{name: "duplicate plan", used: 20, plans: []string{"pro", "pro"}, reasons: []string{"1"}, wantReason: true},
		{name: "combined plans", used: 20, plans: []string{"pro, ultimate"}, reasons: []string{"1"}, wantReason: true},
		{name: "non hosted forged pro", used: 2, nonHosted: true, plans: []string{"pro"}, reasons: []string{"1"}, wantReason: true},
		{name: "non hosted unknown plan", used: 2, nonHosted: true, plans: []string{"enterprise"}, reasons: []string{"1"}, wantReason: true},
		{name: "non hosted duplicate plan", used: 2, nonHosted: true, plans: []string{"pro", "pro"}, reasons: []string{"1"}, wantReason: true},
		{name: "pro domain cap", used: 2, coldDomain: true, plans: []string{"pro"}, reasons: []string{"1"}, wantReason: true},
		{name: "global cap", used: 1, global: true, reasons: []string{"1"}},
		{name: "ramping domain daily cap", used: 50, daily: true, nonHosted: true, ramping: true, reasons: []string{"1"}, wantReason: true},
		{name: "ramping account", used: 10, nonHosted: true, ramping: true, warmDomain: true, reasons: []string{"1"}, wantReason: true},
		{name: "ramping domain", used: 10, nonHosted: true, ramping: true, reasons: []string{"1"}, wantReason: true},
		{name: "free Osprey multiplier", used: 10, burst: true, reasons: []string{"1"}, wantReason: true},
		{name: "pro Osprey multiplier", used: 30, burst: true, plans: []string{"pro"}, reasons: []string{"1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxWarmingTestRig(t)
			const hostedActor = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
			actor, domain, counter := hostedActor, "comail.at", relaystore.InboxRateCounterKey(hostedActor)
			if tc.nonHosted {
				actor, domain, counter = rig.did, rig.domain, rig.did
				tier := relay.TierWarming
				if tc.ramping {
					tier = relay.TierRamping
				}
				if err := rig.store.SetMemberWarmingOverride(t.Context(), actor, tier); err != nil {
					t.Fatal(err)
				}
			} else if _, shared, err := rig.h.lookupPDSActor(t.Context(), actor, []string{"alice@comail.at"}); err != nil || !shared {
				t.Fatalf("hosted sender lookup: shared=%v err=%v", shared, err)
			}
			if tc.warmDomain {
				if err := rig.store.SetDomainWarmingOverride(t.Context(), actor, domain, relay.TierWarmed); err != nil {
					t.Fatal(err)
				}
			}
			if tc.coldDomain {
				if err := rig.store.SetDomainWarmingOverride(t.Context(), rig.did, domain, relay.TierWarming); err != nil {
					t.Fatal(err)
				}
			}
			seedAt := time.Now().UTC()
			if tc.daily {
				// Use another hour in the same UTC day to exhaust only the daily cap.
				seedAt = time.Date(seedAt.Year(), seedAt.Month(), seedAt.Day(), (seedAt.Hour()+1)%24, 0, 0, 0, time.UTC)
			}
			if err := rig.store.CheckAndIncrementSendRates(t.Context(), counter, domain, tc.used, 1000, 1000, 1000, 1000, seedAt); err != nil {
				t.Fatal(err)
			}
			if tc.burst {
				client := &http.Client{Transport: stubRoundTripper{fn: func(*http.Request) *http.Response {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"labels":{"burst_warming":{"status":1}}}`))}
				}}}
				rig.h.ospreyEnforcer = relay.NewOspreyEnforcer("http://osprey.invalid", client)
				// A warmed account has 60 recipients/hour; Osprey halves it to 30.
				rig.h.rateLimiter = relay.NewRateLimiter(rig.store, relay.RateLimiterConfig{GlobalPerMinute: 1})
			}
			if tc.global {
				rig.h.rateLimiter = relay.NewRateLimiter(rig.store, relay.RateLimiterConfig{GlobalPerMinute: 1})
				if err := rig.h.rateLimiter.CheckBatchAndRecordSend(t.Context(), rig.did, rig.domain, 1, 100, 100, 100, 100, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			}
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{OperationID: "op", Sender: "alice@" + domain}}, raw: []byte(minimalRFC5322(domain))}
			rig.h.pdsHost = host
			dialed := false
			rig.h.queue = relay.NewQueue(nil, relay.QueueConfig{
				ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})),
				LookupMX:          func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil },
				DialMX: func(context.Context, string) (net.Conn, error) {
					dialed = true
					return nil, errors.New("synthetic SMTP outage")
				},
			})
			claims := xrpcClaims("pds-plan")
			claims["lxm"] = pdsSubmissionMethod
			body := fmt.Sprintf(`{"actorDid":%q,"operationId":"op","requestDigest":"digest","targetDigest":%q,"attempt":1,"recipients":["bob@example.test"]}`, actor, pdsTargetDigest(pdsTarget{RepoDID: actor}))
			req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
			if !tc.nonHosted {
				req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
			}
			for _, value := range tc.plans {
				req.Header.Add("X-Comail-Inbox-Plan", value)
			}
			for _, value := range tc.reasons {
				req.Header.Add("X-Comail-Inbox-Send-Reasons", value)
			}
			rec := httptest.NewRecorder()
			rig.h.HandlePDSSubmission(rec, req)
			var response struct {
				Outcomes []map[string]any `json:"outcomes"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil || len(response.Outcomes) != 1 || response.Outcomes[0]["status"] != "retry" {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if dialed != tc.wantDial {
				t.Errorf("SMTP attempted=%v, want %v", dialed, tc.wantDial)
			}
			outcome := response.Outcomes[0]
			if tc.wantReason {
				now := time.Now().UTC()
				wantRetry := now.Truncate(time.Hour).Add(time.Hour).Format(time.RFC3339)
				if tc.daily {
					wantRetry = now.Truncate(24 * time.Hour).Add(24 * time.Hour).Format(time.RFC3339)
				}
				if outcome["reason"] != "sending_warmup" || outcome["retryAfter"] != wantRetry {
					t.Errorf("outcome=%v, want sending_warmup with retryAfter=%s", outcome, wantRetry)
				}
			} else if _, reason := outcome["reason"]; reason || outcome["retryAfter"] != nil {
				t.Errorf("unexpected waiting fields: %v", outcome)
			}
			if host.writes != 1 || len(host.last) != 1 || host.last[0].Status != "retry" {
				t.Fatalf("PDS result not recorded: %+v", host)
			}
			encoded, err := json.Marshal(host.last[0])
			if err != nil || strings.Contains(string(encoded), "reason") || strings.Contains(string(encoded), "retryAfter") {
				t.Fatalf("HTTP waiting fields changed the PDS result contract: %s err=%v", encoded, err)
			}
		})
	}
}

type slowPDSAttemptHost struct {
	fakePDSAttemptHost
	delay time.Duration
}

func (h *slowPDSAttemptHost) resolve(ctx context.Context, actor string) (pdsTarget, error) {
	time.Sleep(h.delay)
	return h.fakePDSAttemptHost.resolve(ctx, actor)
}

// Claim, delivery and the PDS result write often outlast the public server's
// short write timeout. Inbox must still receive Relay's answer.
func TestPDSSubmissionAnswersAfterPublicWriteTimeout(t *testing.T) {
	rig := newSendAPITestRig(t)
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	rig.h.pdsHost = &slowPDSAttemptHost{delay: 300 * time.Millisecond}
	server := httptest.NewUnstartedServer(http.HandlerFunc(rig.h.HandlePDSSubmission))
	server.Config.WriteTimeout = 50 * time.Millisecond
	server.Start()
	defer server.Close()
	claims := xrpcClaims("pds-slow-answer")
	claims["lxm"] = pdsSubmissionMethod
	body := `{"actorDid":"` + rig.did + `","operationId":"op","requestDigest":"digest","targetDigest":"sha256-wrong","attempt":1,"recipients":["bob@example.test"]}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("Inbox lost Relay's answer: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}
