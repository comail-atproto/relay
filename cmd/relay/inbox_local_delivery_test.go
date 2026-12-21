// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

const localDeliveryTestToken = "synthetic-inbox-local-delivery-token-0000"

// fakeInboxMailboxes is the Inbox side of local delivery. Like the Space Host,
// it keeps one copy per key and answers a repeat with the first receipt.
type fakeInboxMailboxes struct {
	mu          sync.Mutex
	targets     map[string]string // address to mailbox binding digest
	copies      map[string][]byte // key to stored bytes
	resolves    int
	resolveErr  error
	deliverErr  error // returned before any write
	loseAnswers int   // write, then fail the answer this many times
}

func (f *fakeInboxMailboxes) start(t *testing.T) *appcontrol.Client {
	t.Helper()
	server, err := appcontrol.NewServer("inbox-local-delivery", localDeliveryTestToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	appcontrol.Register(server, "ResolveLocalRecipient", func(_ context.Context, in struct {
		Address string `json:"address"`
	}) (inboxLocalRecipientResponse, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.resolves++
		if f.resolveErr != nil {
			return inboxLocalRecipientResponse{}, f.resolveErr
		}
		if target := f.targets[in.Address]; target != "" {
			return inboxLocalRecipientResponse{Decision: "local", Target: target}, nil
		}
		return inboxLocalRecipientResponse{Decision: "external"}, nil
	})
	appcontrol.Register(server, "DeliverLocal", func(_ context.Context, in inboxLocalDeliveryRequest) (inboxLocalDeliveryResponse, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.deliverErr != nil {
			return inboxLocalDeliveryResponse{}, f.deliverErr
		}
		if f.targets[in.Address] != in.Target {
			return inboxLocalDeliveryResponse{Decision: "moved"}, nil
		}
		if _, stored := f.copies[in.Key]; !stored {
			f.copies[in.Key] = append([]byte(nil), in.Raw...)
		}
		if f.loseAnswers > 0 {
			f.loseAnswers--
			return inboxLocalDeliveryResponse{}, errors.New("answer lost after commit")
		}
		sum := sha256.Sum256(in.Raw)
		return inboxLocalDeliveryResponse{Decision: "delivered", Fingerprint: "sha256-" + strings.Repeat("f", 64), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(in.Raw))}, nil
	})
	dir, err := os.MkdirTemp("/tmp", "ild-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "authority.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: server}
	go httpServer.Serve(listener)
	t.Cleanup(func() { _ = httpServer.Close() })
	wire, err := appcontrol.NewClient(path, "inbox-local-delivery", localDeliveryTestToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	return wire
}

func TestInboxLocalDeliverySkipsSMTPAndNeverFallsBackToIt(t *testing.T) {
	const (
		alice = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
		bobA  = "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		bobB  = "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := &rfc8058TestRig{sendAPITestRig: newSendAPITestRigWithStore(t, store).withPipeline(t), spool: relay.NewSpool(t.TempDir())}
	rig.h.cfg.PDSHostedDomainOwner = rig.did
	if err := store.EnableInboxDeliverySenders(t.Context()); err != nil {
		t.Fatal(err)
	}
	signing, err := store.GetMemberDomain(t.Context(), rig.domain)
	if err != nil {
		t.Fatal(err)
	}
	signing.Domain = "comail.at"
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, signing); err != nil {
		t.Fatal(err)
	}
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{Sender: "alice@comail.at"}}}
	rig.h.pdsHost = host
	inbox := &fakeInboxMailboxes{targets: map[string]string{"bob@comail.at": bobA}, copies: map[string][]byte{}}
	wire := inbox.start(t)
	rig.h.inboxLocalDeliveries = wire

	// The external fixture counts every MX lookup and SMTP session.
	var smtpMu sync.Mutex
	var lookups, sessions []string
	smtpReply := "250 ok"
	dial := func(_ context.Context, mx string) (net.Conn, error) {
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
					fmt.Fprint(server, "250 mx.example.test\r\n")
				case strings.HasPrefix(line, "MAIL FROM:"):
					fmt.Fprint(server, "250 ok\r\n")
				case strings.HasPrefix(line, "RCPT TO:"):
					smtpMu.Lock()
					sessions = append(sessions, strings.TrimSpace(strings.TrimPrefix(line, "RCPT TO:")))
					reply := smtpReply
					smtpMu.Unlock()
					fmt.Fprint(server, reply+"\r\n")
				case line == "DATA\r\n":
					fmt.Fprint(server, "354 go\r\n")
					for line != ".\r\n" {
						if line, err = r.ReadString('\n'); err != nil {
							return
						}
					}
					fmt.Fprint(server, "250 ok\r\n")
				default:
					return
				}
			}
		}()
		return client, nil
	}
	lookup := func(_ context.Context, domain string) ([]*net.MX, error) {
		smtpMu.Lock()
		lookups = append(lookups, domain)
		smtpMu.Unlock()
		return []*net.MX{{Host: "mx.example.test"}}, nil
	}
	q := relay.NewQueue(nil, relay.QueueConfig{RelayDomain: "relay.example.test", ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})), LookupMX: lookup, DialMX: dial})
	q.SetSpool(rig.spool)
	rig.h.queue = q

	message := func(operation string) []byte {
		return []byte("Message-ID: <" + operation + "@comail.at>\r\nFrom: alice@comail.at\r\nTo: bob@comail.at\r\nBcc: hidden@example.test\r\nSubject: hi\r\n\r\nhello")
	}
	send := func(operation string, attempt uint32, raw []byte, recipients ...string) []pdsOutcome {
		t.Helper()
		host.state.Intent.OperationID, host.raw = operation, raw
		claims := xrpcClaims(fmt.Sprintf("pds-%s-%d", operation, attempt))
		claims["lxm"] = pdsSubmissionMethod
		body := fmt.Sprintf(`{"actorDid":%q,"operationId":%q,"requestDigest":"digest","targetDigest":%q,"attempt":%d,"recipients":["%s"]}`, alice, operation, pdsTargetDigest(pdsTarget{RepoDID: alice}), attempt, strings.Join(recipients, `","`))
		req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(body))
		req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
		req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
		rec := httptest.NewRecorder()
		rig.h.HandlePDSSubmission(rec, req)
		if rec.Code != http.StatusOK || len(host.last) != len(recipients) {
			t.Fatalf("%s attempt %d: status=%d body=%s outcomes=%+v", operation, attempt, rec.Code, rec.Body.String(), host.last)
		}
		return host.last
	}
	local := func(outcome pdsOutcome) bool {
		return outcome.Status == "accepted" && outcome.SMTPCode == 0 && localDeliveryDigest.MatchString(outcome.Receipt)
	}
	smtpUse := func() (int, int) {
		smtpMu.Lock()
		defer smtpMu.Unlock()
		return len(lookups), len(sessions)
	}
	wantSMTP := func(step string, wantLookups, wantSessions int) {
		t.Helper()
		if gotLookups, gotSessions := smtpUse(); gotLookups != wantLookups || gotSessions != wantSessions {
			t.Fatalf("%s: %d MX lookups and %d SMTP sessions, want %d and %d", step, gotLookups, gotSessions, wantLookups, wantSessions)
		}
	}
	copies := func() int {
		inbox.mu.Lock()
		defer inbox.mu.Unlock()
		return len(inbox.copies)
	}

	// A local send is accepted on a receipt, with no MX lookup or SMTP session.
	first := send("first", 1, message("first"), "bob@comail.at")
	if !local(first[0]) || copies() != 1 {
		t.Fatalf("local send = %+v with %d copies", first, copies())
	}
	wantSMTP("local send", 0, 0)
	for _, stored := range inbox.copies {
		if bytes.Contains(stored, []byte("Bcc:")) || bytes.Contains(stored, []byte("DKIM-Signature:")) || !bytes.HasSuffix(stored, []byte("Subject: hi\r\n\r\nhello")) {
			t.Fatalf("recipient copy = %q", stored)
		}
	}

	// A second send of the same bytes is a second message.
	if again := send("second", 1, message("first"), "bob@comail.at"); !local(again[0]) || again[0].Receipt == first[0].Receipt || copies() != 2 {
		t.Fatalf("second send = %+v with %d copies", again, copies())
	}

	// Mixed recipients keep separate outcomes. The external one fails first.
	smtpReply = "451 try later"
	mixed := send("mixed", 1, message("mixed"), "bob@comail.at", "dave@example.test")
	if !local(mixed[0]) || mixed[1].Status != "retry" || mixed[1].SMTPCode != 451 || mixed[1].Receipt != "" {
		t.Fatalf("mixed send = %+v", mixed)
	}
	wantSMTP("mixed send", 1, 1)
	smtpReply = "250 ok"
	if retry := send("mixed", 2, message("mixed"), "dave@example.test"); retry[0].Status != "accepted" || retry[0].SMTPCode != 250 || copies() != 3 {
		t.Fatalf("external retry = %+v with %d local copies", retry, copies())
	}
	wantSMTP("external retry", 2, 2)

	// A write whose answer is lost is retried and finds the first copy. The
	// retry adds no audit row, so the send is charged once.
	auditRows := func() int {
		t.Helper()
		rows, err := store.ListSentEmailsForMember(t.Context(), alice, relaystore.SentEmailsFilter{}, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	inbox.loseAnswers = 1
	if lost := send("lost", 1, message("lost"), "bob@comail.at"); lost[0].Status != "retry" || lost[0].SMTPCode != 0 || copies() != 4 {
		t.Fatalf("lost answer = %+v with %d copies", lost, copies())
	}
	rowsBeforeRetry := auditRows()
	if found := send("lost", 2, message("lost"), "bob@comail.at"); !local(found[0]) || copies() != 4 || auditRows() != rowsBeforeRetry {
		t.Fatalf("retry after a lost answer = %+v with %d copies and %d new audit rows", found, copies(), auditRows()-rowsBeforeRetry)
	}

	// A directory failure decides nothing: no write and no SMTP.
	inbox.resolveErr = errors.New("directory unavailable")
	if deferred := send("directory", 1, message("directory"), "bob@comail.at"); deferred[0].Status != "retry" || copies() != 4 {
		t.Fatalf("directory failure = %+v with %d copies", deferred, copies())
	}
	inbox.resolveErr = nil
	if later := send("directory", 2, message("directory"), "bob@comail.at"); !local(later[0]) || copies() != 5 {
		t.Fatalf("send after the directory returned = %+v with %d copies", later, copies())
	}

	// After the mailbox is chosen, a moved or unavailable mailbox is never
	// replaced by another mailbox or by SMTP, and the last attempt does not
	// call an unconfirmed write a failure.
	inbox.deliverErr = errors.New("mailbox unavailable")
	if down := send("moved", 1, message("moved"), "bob@comail.at"); down[0].Status != "retry" {
		t.Fatalf("unavailable mailbox = %+v", down)
	}
	inbox.deliverErr = nil
	inbox.targets["bob@comail.at"] = bobB
	before := inbox.resolves
	if moved := send("moved", 2, message("moved"), "bob@comail.at"); moved[0].Status != "retry" || inbox.resolves != before {
		t.Fatalf("moved mailbox = %+v after %d new lookups", moved, inbox.resolves-before)
	}
	delete(inbox.targets, "bob@comail.at")
	if gone := send("moved", 3, message("moved"), "bob@comail.at"); gone[0].Status != "retry" {
		t.Fatalf("removed mailbox = %+v", gone)
	}
	rig.h.inboxLocalDeliveries = nil
	if off := send("moved", 4, message("moved"), "bob@comail.at"); off[0].Status != "retry" {
		t.Fatalf("route turned off = %+v", off)
	}
	rig.h.inboxLocalDeliveries = wire
	if last := send("moved", 5, message("moved"), "bob@comail.at"); last[0].Status != "ambiguous" || copies() != 5 {
		t.Fatalf("last attempt = %+v with %d copies", last, copies())
	}
	wantSMTP("pinned recipient", 2, 2)

	// Addresses that Inbox does not call local, and large messages, use SMTP.
	inbox.targets["bob@comail.at"] = bobA
	if alias := send("external", 1, message("external"), "bob+tag@comail.at"); alias[0].Status != "accepted" || alias[0].SMTPCode != 250 || alias[0].Receipt != "" {
		t.Fatalf("non-mailbox address = %+v", alias)
	}
	large := append(message("large"), bytes.Repeat([]byte("x"), maxLocalDeliveryBytes)...)
	if big := send("large", 1, large, "bob@comail.at"); big[0].Status != "accepted" || big[0].SMTPCode != 250 || copies() != 5 {
		t.Fatalf("large message = %+v with %d local copies", big, copies())
	}
	wantSMTP("SMTP recipients", 4, 4)

	// A sender hold stops the send before the recipient mailbox is contacted.
	if _, err := store.SetInboxSendingPause(t.Context(), alice, true, "synthetic hold", rig.did); err != nil {
		t.Fatal(err)
	}
	before = inbox.resolves
	host.state.Intent.OperationID, host.raw = "held", message("held")
	claims := xrpcClaims("pds-held")
	claims["lxm"] = pdsSubmissionMethod
	req := httptest.NewRequest("POST", "/internal/pds-submission", strings.NewReader(fmt.Sprintf(`{"actorDid":%q,"operationId":"held","requestDigest":"digest","targetDigest":%q,"attempt":1,"recipients":["bob@comail.at"]}`, alice, pdsTargetDigest(pdsTarget{RepoDID: alice}))))
	req.Header.Set("X-Comail-Inbox-Mailbox", "alice@comail.at")
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSubmission(rec, req)
	if rec.Code != http.StatusServiceUnavailable || inbox.resolves != before || copies() != 5 {
		t.Fatalf("held sender: status=%d, %d lookups, %d copies", rec.Code, inbox.resolves-before, copies())
	}
}
