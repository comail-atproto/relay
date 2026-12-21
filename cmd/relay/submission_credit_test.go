// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

func TestSubmissionCreditBudgetAcrossProtocols(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	t.Run("default off", func(t *testing.T) {
		setSubmissionBudget(t, rig, 0)
		body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, authedRequest(rig, body))
		if rec.Code != http.StatusOK {
			t.Fatalf("send with billing disabled: %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("competing SMTP HTTP and XRPC batches", func(t *testing.T) {
		setSubmissionBudget(t, rig, 2)
		rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
		spool := setCreditSpool(t, rig)
		priv := rig.withServiceAuth(t)
		grantApp(t, rig)
		member, err := rig.h.Lookup(t.Context(), rig.did)
		if err != nil {
			t.Fatal(err)
		}
		from := "alice@" + rig.domain
		recipients := []string{"bob@example.test", "bob@example.test"}
		body := fmt.Sprintf(`{"from":%q,"to":[%q,%q],"subject":"hi","text":"hello"}`, from, recipients[0], recipients[1])
		authMember := buildSendAuthMember(member, &member.Domains[0])
		before := rig.h.queue.Depth()
		var accepted atomic.Int32
		var wg sync.WaitGroup
		wg.Go(func() {
			err := rig.h.Accept(t.Context(), authMember, from, recipients, []byte(minimalRFC5322(rig.domain)))
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, relaystore.ErrInsufficientCredits) {
				t.Errorf("SMTP acceptance: %v", err)
			}
		})
		for i := range 6 {
			wg.Go(func() {
				rec := httptest.NewRecorder()
				if i%2 == 0 {
					rig.h.HandleSendAPI(rec, authedRequest(rig, body))
				} else {
					token := mintXRPCToken(t, priv, xrpcClaims(fmt.Sprintf("credit-test-%d", i)))
					rig.h.HandleXRPCSendMessage(rec, xrpcRequest(token, body))
				}
				if rec.Code == http.StatusOK {
					accepted.Add(1)
				} else if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), "INSUFFICIENT_CREDITS") {
					t.Errorf("credit response: %d %s", rec.Code, rec.Body)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 1 || rig.h.queue.Depth() != before+2 {
			t.Fatalf("accepted batches=%d, queue depth=%d, previous depth=%d", accepted.Load(), rig.h.queue.Depth(), before)
		}
		spooled, err := spool.LoadAll()
		if err != nil || len(spooled) != 2 {
			t.Fatalf("spooled recipients: %d, %v", len(spooled), err)
		}
		pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10)
		if err != nil || len(pending) != 1 || pending[0].RecipientCount != 2 {
			t.Fatalf("pending credit usage: %v, %v", pending, err)
		}
	})
}

func setSubmissionBudget(t *testing.T, rig *sendAPITestRig, credits int64) {
	t.Helper()
	setSubmissionCohort(t, rig, 1, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: credits})
}

// setCreditSpool attaches a spool that can answer the acceptance lookup
// EnqueueCreditBatch requires.
func setCreditSpool(t *testing.T, rig *sendAPITestRig) *relay.Spool {
	t.Helper()
	return setCreditSpoolDir(t, rig, t.TempDir())
}

func setCreditSpoolDir(t *testing.T, rig *sendAPITestRig, dir string) *relay.Spool {
	t.Helper()
	spool := relay.NewSpool(dir)
	spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return rig.store.HasAcceptedCreditUsage(t.Context(), id)
	})
	rig.h.queue.SetSpool(spool)
	return spool
}

func setSubmissionCohort(t *testing.T, rig *sendAPITestRig, revision int64, accounts ...relaystore.CreditBudgetAccount) {
	t.Helper()
	now := time.Now().UTC()
	if err := rig.store.ReplaceCreditBudgets(t.Context(), relaystore.CreditBudgetSnapshot{
		Revision: revision, GeneratedAt: now.Add(time.Duration(revision) * time.Second), ExpiresAt: now.Add(time.Hour),
		EnforcementActive: true, Accounts: accounts,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSubmissionCreditChargesQueuedRecipientsOnly(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 2)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	for _, recipient := range []string{"gone1@example.test", "gone2@example.test"} {
		if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, relaystore.SuppressionSourceUnsubscribePost); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"from":"alice@` + rig.domain + `","to":["kept@example.test","gone1@example.test","gone2@example.test"],"subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))
	if rec.Code != http.StatusOK {
		t.Fatalf("send: %d %s", rec.Code, rec.Body)
	}
	events, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10)
	if err != nil || len(events) != 1 || events[0].RecipientCount != 1 {
		t.Fatalf("pending credit usage: %v, %v", events, err)
	}
	if rig.h.queue.Depth() != 1 {
		t.Fatalf("queue depth = %d, want 1", rig.h.queue.Depth())
	}
}

func TestSubmissionCreditSettlesOnlyEnforcedCohort(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	send := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, authedRequest(rig, body))
		return rec
	}
	pending := func() []relaystore.CreditUsage {
		t.Helper()
		events, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10)
		if err != nil {
			t.Fatal(err)
		}
		return events
	}

	setSubmissionCohort(t, rig, 1, relaystore.CreditBudgetAccount{DID: "did:plc:outsidecohortaaaaaaaaaaaa", Enforced: true, SpendableCredits: 100})
	if rec := send(); rec.Code != http.StatusOK {
		t.Fatalf("non-cohort send: %d %s", rec.Code, rec.Body)
	}
	if events := pending(); len(events) != 0 {
		t.Fatalf("non-cohort settlement rows: %v", events)
	}

	setSubmissionCohort(t, rig, 2, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: 100})
	if rec := send(); rec.Code != http.StatusOK {
		t.Fatalf("cohort send: %d %s", rec.Code, rec.Body)
	}
	if events := pending(); len(events) != 1 || events[0].RecipientCount != 1 {
		t.Fatalf("cohort settlement rows: %v", events)
	}
}

func TestSubmissionCreditExpiredBudgetDefersRetryably(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	// Zero grace and overdraft: an expired budget is unavailable, so a
	// funded sender must get a retryable deferral, never a permanent
	// insufficient-credits rejection.
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	now := time.Now().UTC()
	if err := rig.store.ReplaceCreditBudgets(t.Context(), relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		EnforcementActive: true,
		Accounts:          []relaystore.CreditBudgetAccount{{DID: rig.did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "TEMPORARILY_UNAVAILABLE") {
		t.Fatalf("expired budget HTTP: %d %s, want retryable 503", rec.Code, rec.Body)
	}

	member, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	authMember := buildSendAuthMember(member, &member.Domains[0])
	from := "alice@" + rig.domain
	err = rig.h.Accept(t.Context(), authMember, from, []string{"bob@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		t.Fatalf("expired budget SMTP: %v, want ErrCreditBudgetUnavailable", err)
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("expired budget SMTP code: %v (%+v), want 451", err, smtpErr)
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
	if pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending credit usage: %v, %v", pending, err)
	}
}

func TestSubmissionCreditRecordsSuppressionBypass(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 10)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	rig.h.sentinel = sentinel.New(rig.store, sentinel.Config{Enabled: true}, nil)

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	const recipient = "bob@example.test"
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, relaystore.SuppressionSourceUnsubscribePost); err != nil {
		t.Fatal(err)
	}
	msg := "X-Atmos-Category: mfa-otp\r\n" + minimalRFC5322(rig.domain)
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{recipient}, []byte(msg))
	if err != nil {
		t.Fatalf("billed transactional send: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("outcomes = %+v, want one accepted recipient", outcomes)
	}
	profile, err := rig.store.GetSentinelProfile(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	if profile.WindowSuppressionBypasses != 1 {
		t.Fatalf("suppression bypasses = %d, want 1 for a billed bypassed send", profile.WindowSuppressionBypasses)
	}
	pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending credit usage: %v, %v", pending, err)
	}
}

func TestSubmissionCreditCohortJoinRejectsAndOutsideCohortPassesUncharged(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	send := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, authedRequest(rig, body))
		return rec
	}

	// Outside the cohort: accepted through the credit path and left
	// uncharged, with no settlement row.
	setSubmissionCohort(t, rig, 1, relaystore.CreditBudgetAccount{DID: "did:plc:outsidecohortaaaaaaaaaaaa", Enforced: true, SpendableCredits: 100})
	if rec := send(); rec.Code != http.StatusOK {
		t.Fatalf("outside-cohort send: %d %s", rec.Code, rec.Body)
	}
	if pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("outside-cohort pending rows: %v, %v", pending, err)
	}

	// Joined the cohort with no credits: the reservation inside the
	// enqueue path is the source of truth and rejects the send.
	setSubmissionCohort(t, rig, 2, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: 0})
	if rec := send(); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("cohort send with no credits: %d %s, want 402", rec.Code, rec.Body)
	}
	if depth := rig.h.queue.Depth(); depth != 1 {
		t.Fatalf("queue depth = %d, want 1 (only the outside-cohort send)", depth)
	}
}

func TestSubmissionCreditRejectionLeavesNoMessageRows(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	spoolDir := t.TempDir()
	setCreditSpoolDir(t, rig, spoolDir)
	setSubmissionBudget(t, rig, 0)
	before, err := rig.store.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const attempts = 3
	for range attempts {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
		if rec.Code != http.StatusPaymentRequired {
			t.Fatalf("unfunded send: %d %s", rec.Code, rec.Body)
		}
	}
	after, err := rig.store.Stats(t.Context())
	if err != nil || after.Messages != before.Messages {
		t.Fatalf("messages after %d unfunded retries = %d, want %d (err %v)", attempts, after.Messages, before.Messages, err)
	}
	if pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("credit usage after rejection: %v, %v", pending, err)
	}
	// The budget precheck rejects before staging, so no .credit spool
	// copy from an unfunded retry stays on disk.
	spoolFiles, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range spoolFiles {
		if filepath.Ext(f.Name()) == ".credit" {
			t.Fatalf("unfunded retry left spool file %s", f.Name())
		}
	}
	// The sender can retry once funded: the rejected rows must not block it
	// or count against the new reservation.
	setSubmissionCohort(t, rig, 2, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: 1})
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusOK {
		t.Fatalf("funded retry: %d %s", rec.Code, rec.Body)
	}
	if depth := rig.h.queue.Depth(); depth != 1 {
		t.Fatalf("queue depth = %d, want 1", depth)
	}
}

// An unfunded batch must be rejected before Relay builds and signs a copy per
// recipient, and the already-reserved sending quota must be refunded.
func TestSubmissionCreditRejectsBeforeSigningAndRefundsQuota(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 0)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	// Force signing to fail if it ever runs: the strict signer refuses
	// without operator keys. The budget rejection must happen first.
	rig.h.operatorKeys = nil
	now := time.Now().UTC()
	beforeRates, err := rig.store.GetSendRateCounts(t.Context(), rig.did, rig.domain, now)
	if err != nil {
		t.Fatal(err)
	}
	beforeStats, err := rig.store.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), "INSUFFICIENT_CREDITS") {
		t.Fatalf("unfunded send: %d %s, want 402 INSUFFICIENT_CREDITS before signing", rec.Code, rec.Body)
	}
	afterRates, err := rig.store.GetSendRateCounts(t.Context(), rig.did, rig.domain, now)
	if err != nil {
		t.Fatal(err)
	}
	if afterRates != beforeRates {
		t.Fatalf("sending quota after rejected submission = %+v, want %+v", afterRates, beforeRates)
	}
	afterStats, err := rig.store.Stats(t.Context())
	if err != nil || afterStats.Messages != beforeStats.Messages {
		t.Fatalf("messages after rejected submission = %d, want %d (err %v)", afterStats.Messages, beforeStats.Messages, err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0", depth)
	}
}

// Regression: a recipient that fails preparation must not stop the
// batch or be charged. Each recipient's budget check runs only after
// its insert succeeds, so with one credit the first recipient's failed
// insert never counts: only the queued second recipient is charged
// one credit and the failed recipient's quota is refunded.
func TestSubmissionCreditPartialInsertFailureUsesOneCredit(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	if _, err := rig.store.SQLDB().Exec(`CREATE TRIGGER reject_recipient BEFORE INSERT ON messages WHEN NEW.to_addr = 'failed@example.test' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	setSubmissionBudget(t, rig, 1)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	at := time.Now().UTC()
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain, []string{"failed@example.test", "ok@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if err != nil || len(outcomes) != 2 || outcomes[0].Err == nil || outcomes[1].Err != nil {
		t.Fatalf("outcomes=%+v err=%v; want failed recipient isolated and ok recipient accepted", outcomes, err)
	}
	if rig.h.queue.Depth() != 1 {
		t.Fatalf("queue depth = %d, want 1", rig.h.queue.Depth())
	}
	pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10)
	if err != nil || len(pending) != 1 || pending[0].RecipientCount != 1 {
		t.Fatalf("pending credit usage: %v, %v; want one credit for the queued recipient", pending, err)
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
			t.Errorf("%s counts account=%d domain=%d, want one (one used, one refunded)", window.kind, account, domain)
		}
	}
}

// Regression: when every recipient prepares but the sender has only
// one credit, the whole submission is rejected before any DKIM
// signing: no message rows remain (rows inserted during preparation
// are cleaned up) and all three quota units are refunded.
func TestSubmissionCreditAbortBeforeSigningExcessRecipients(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 1)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	before, err := rig.store.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{"one@example.test", "two@example.test", "three@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("err = %v (outcomes=%+v), want whole-message ErrInsufficientCredits", err, outcomes)
	}
	if outcomes != nil {
		t.Fatalf("outcomes = %+v, want nil for a whole-message rejection", outcomes)
	}
	after, err := rig.store.Stats(t.Context())
	if err != nil || after.Messages != before.Messages {
		t.Fatalf("messages after rejection = %d, want %d (err %v); no queued rows may remain", after.Messages, before.Messages, err)
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
	if pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending credit usage: %v, %v", pending, err)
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
			t.Errorf("%s counts account=%d domain=%d, want zero (all three units refunded)", window.kind, account, domain)
		}
	}
}

// Regression: with two credits and three recipients, the submission
// is rejected before Relay DKIM-signs any recipient copy, and the DB
// rows inserted during preparation are cleaned up, so no message
// rows remain for the over-budget submission. Signing would fail
// without operator keys if it ever ran.
func TestSubmissionCreditOverBudgetRejectsBeforeAnyInsert(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 2)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	rig.h.operatorKeys = nil
	setCreditSpool(t, rig)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	before, err := rig.store.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{"one@example.test", "two@example.test", "three@example.test"}, []byte(minimalRFC5322(rig.domain)))
	if !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("err = %v (outcomes=%+v), want whole-message ErrInsufficientCredits", err, outcomes)
	}
	if outcomes != nil {
		t.Fatalf("outcomes = %+v, want nil for a whole-message rejection", outcomes)
	}
	after, err := rig.store.Stats(t.Context())
	if err != nil || after.Messages != before.Messages {
		t.Fatalf("messages after rejection = %d, want %d (err %v); no rows may remain", after.Messages, before.Messages, err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0", depth)
	}
	if pending, err := rig.store.ListPendingCreditUsageSettlements(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending credit usage: %v, %v", pending, err)
	}
}

func TestSubmissionCreditFailsClosedWithoutBudget(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold cache: %d %s", rec.Code, rec.Body)
	}
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
}

// Regression: a non-credit spool failure persists each recipient row as
// failed, so it must keep their sending-quota charge exactly like the
// ordinary enqueue failure path. Refunding it would let retries against an
// unwritable spool insert unbounded failed rows for free. A credit rejection
// is different: it deletes the rows, so it refunds the quota.
func TestSubmissionCreditSpoolFailureKeepsQuotaCharge(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 5)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	// An unwritable spool directory fails staging after the rows exist.
	setCreditSpoolDir(t, rig, filepath.Join(t.TempDir(), "missing"))
	at := time.Now().UTC()
	counts := func() relaystore.SendRateCounts {
		t.Helper()
		got, err := rig.store.GetSendRateCounts(t.Context(), rig.did, rig.domain, at)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := counts()
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("spool staging failure: %d %s, want retryable 503", rec.Code, rec.Body)
	}
	if after := counts(); after == before {
		t.Fatal("spool staging failure refunded the sending quota for persisted failed rows")
	}
	failed, err := rig.store.ListSentEmailsForMember(t.Context(), rig.did, relaystore.SentEmailsFilter{Status: relaystore.MsgFailed}, 10, 0)
	if err != nil || len(failed) != 1 {
		t.Fatalf("failed rows after spool staging failure: %d, %v; want 1", len(failed), err)
	}

	// A credit rejection deletes its rows and refunds the quota.
	setSubmissionCohort(t, rig, 2, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: 0})
	before = counts()
	rec = httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("credit rejection: %d %s, want 402", rec.Code, rec.Body)
	}
	if after := counts(); after != before {
		t.Fatalf("credit rejection kept quota: after=%+v before=%+v, want refunded", after, before)
	}
	if failed, err := rig.store.ListSentEmailsForMember(t.Context(), rig.did, relaystore.SentEmailsFilter{Status: relaystore.MsgFailed}, 10, 0); err != nil || len(failed) != 1 {
		t.Fatalf("failed rows after credit rejection: %d, %v; want the earlier row only", len(failed), err)
	}
}

// A retried billed PDS submission reuses the message row and the credit the
// earlier attempt already accepted for it. Even with zero credits left the
// retry must succeed without a second charge, a second queued copy, or a
// second lifetime send.
func TestSubmissionCreditRetryReusesExistingRow(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	setSubmissionBudget(t, rig, 1)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	member := lookupAuthMember(t, rig)
	recipients := []string{"bob@example.test"}
	accept := func(accounting *pdsAccounting) error {
		_, err := rig.h.acceptWithDelivery(ctx, member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), false, nil, accounting)
		return err
	}
	pendingCredits := func() int64 {
		t.Helper()
		events, err := rig.store.ListPendingCreditUsageSettlements(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		for _, event := range events {
			total += event.RecipientCount
		}
		return total
	}
	sendCount := func() int64 {
		t.Helper()
		m, err := rig.store.GetMember(ctx, rig.did)
		if err != nil {
			t.Fatal(err)
		}
		return m.SendCount
	}
	rows, err := rig.store.PreparePDSAccounting(ctx, rig.did, "op-credit-retry", 1, recipients)
	if err != nil {
		t.Fatal(err)
	}
	accounting := &pdsAccounting{actor: rig.did, operation: "op-credit-retry", entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
	if err := accept(accounting); err != nil {
		t.Fatalf("first attempt: %v", err)
	}
	if got := sendCount(); got != 1 {
		t.Fatalf("send count after first attempt = %d, want 1", got)
	}
	if got := pendingCredits(); got != 1 {
		t.Fatalf("credit usage after first attempt = %d, want 1", got)
	}

	// The retry has no credits left: the earlier accepted charge covers it.
	rows, err = rig.store.PreparePDSAccounting(ctx, rig.did, "op-credit-retry", 2, recipients)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].MessageID == 0 {
		t.Fatal("retry did not reuse the message row")
	}
	if !rows[0].CreditCharged {
		t.Fatal("retry accounting entry is not marked credit_charged")
	}
	accounting.entries[recipients[0]] = rows[0]
	if err := accept(accounting); err != nil {
		t.Fatalf("retry with no credits left: %v", err)
	}
	if got := sendCount(); got != 1 {
		t.Errorf("send count after retry = %d, want 1: an existing row is not a new send", got)
	}
	if got := pendingCredits(); got != 1 {
		t.Errorf("credit usage after retry = %d, want 1: the retry must not charge again", got)
	}
	if depth := rig.h.queue.Depth(); depth != 1 {
		t.Errorf("queue depth after retry = %d, want 1: the retry must not queue a duplicate", depth)
	}
}

// A row persisted by an earlier attempt that never committed its credit
// reservation is still uncharged. A later retry that is rejected must keep
// that row instead of deleting it as if this attempt had inserted it.
func TestSubmissionCreditRetryKeepsUnchargedFailedRow(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{8}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	setSubmissionBudget(t, rig, 1)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	member := lookupAuthMember(t, rig)
	recipients := []string{"bob@example.test"}
	const operation = "op-credit-uncharged"
	if _, err := rig.store.PreparePDSAccounting(ctx, rig.did, operation, 1, recipients); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.store.CheckAndIncrementPDSSendRates(ctx, rig.did, rig.domain, operation, recipients, 100, 1000, 100, 1000, time.Now()); err != nil {
		t.Fatal(err)
	}
	msgID, err := rig.store.InsertCreditBatchPDSMessageWithBounceRoute(ctx, &relaystore.Message{
		MemberDID: rig.did, FromAddr: "alice@" + rig.domain, ToAddr: recipients[0],
		Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
	}, 0, operation, "msg_uncharged_earlier")
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.store.UpdateMessageStatus(ctx, msgID, relaystore.MsgFailed, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := rig.store.PreparePDSAccounting(ctx, rig.did, operation, 2, recipients)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].CreditCharged {
		t.Fatal("earlier row is marked credit_charged before its batch was accepted")
	}
	accounting := &pdsAccounting{actor: rig.did, operation: operation, entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
	// Inflate the reservation so its transactional budget check fails after
	// the read-only precheck passed.
	if _, err := rig.store.SQLDB().ExecContext(ctx, `
		CREATE TRIGGER inflate_credit_usage AFTER INSERT ON credit_usage
		WHEN NEW.recipient_count = 1
		BEGIN
			INSERT INTO credit_usage (message_id, payer_did, recipient_count, accepted_at)
			VALUES ('msg_inflated', NEW.payer_did, 100, NEW.accepted_at);
		END;`); err != nil {
		t.Fatal(err)
	}
	_, err = rig.h.acceptWithDelivery(ctx, member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), false, nil, accounting)
	if !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("over-budget retry: %v, want ErrInsufficientCredits", err)
	}
	if msg, err := rig.store.GetMessage(ctx, msgID); err != nil || msg == nil {
		t.Fatalf("uncharged failed row after rejected retry: %v, %v; want kept", msg, err)
	}
}

// A queue that fills after the early capacity check must still be reported as
// QUEUE_FULL, delete the rows this attempt inserted, and refund the sending
// quota it reserved. The domain-control verifier blocks the submission right
// after the early check, so filling the queue here is deterministic.
func TestSubmissionCreditLateQueueFullRefundsQuota(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	setSubmissionBudget(t, rig, 5)
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setCreditSpool(t, rig)
	tinyQueue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{MaxSize: 1, Workers: 0})
	tinyQueue.SetMetrics(rig.h.metrics)
	rig.h.queue = tinyQueue

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{verify: func(_, _ string) (bool, string, error) {
		once.Do(func() { close(entered) })
		<-release
		return true, "atmos-control", nil
	}}
	at := time.Now().UTC()
	type response struct {
		code int
		body string
	}
	done := make(chan response, 1)
	go func() {
		rec := httptest.NewRecorder()
		rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
		done <- response{rec.Code, rec.Body.String()}
	}()
	<-entered
	// The submission passed the early HasCapacity check and is now paused
	// before its credit batch is enqueued.
	if err := tinyQueue.Enqueue(&relay.QueueEntry{
		ID: 999, From: "x@x.test", To: relay.NewRecipientFromEmail("y@y.test"), Data: []byte("..."), MemberDID: "preseed",
	}); err != nil {
		t.Fatalf("fill queue: %v", err)
	}
	close(release)
	got := <-done
	if got.code != http.StatusServiceUnavailable || !strings.Contains(got.body, "QUEUE_FULL") {
		t.Fatalf("late queue full: %d %s, want 503 QUEUE_FULL", got.code, got.body)
	}
	if total, _, err := rig.store.GetMessageCounts(t.Context(), rig.did, time.Time{}); err != nil || total != 0 {
		t.Fatalf("messages after late queue full = %d (err %v), want 0", total, err)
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
			t.Errorf("%s counts account=%d domain=%d, want the reserved quota refunded", window.kind, account, domain)
		}
	}
}

// A PDS row accepted before credit enforcement (or by an earlier deploy) is
// reused by a retried submission. If that retry is rejected, its temporary
// batch membership must not outlive the rejection: startup cleanup would
// otherwise delete the earlier attempt's live queued row and its spool copy.
func TestSubmissionCreditRetryKeepsReusedPDSRow(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{6}, 32)))
	rig := newSendAPITestRigWithStore(t, store).withPipeline(t)
	spoolDir := t.TempDir()
	setCreditSpoolDir(t, rig, spoolDir)
	// Billing is configured but not enforcing: the first attempt takes the
	// ordinary queue path and never charges the row.
	rig.h.creditPolicy = &relaystore.CreditPolicy{}
	member := lookupAuthMember(t, rig)
	recipients := []string{"bob@example.test"}
	const operation = "op-credit-reused"
	accept := func(accounting *pdsAccounting) error {
		_, err := rig.h.acceptWithDelivery(ctx, member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), false, nil, accounting)
		return err
	}
	rows, err := rig.store.PreparePDSAccounting(ctx, rig.did, operation, 1, recipients)
	if err != nil {
		t.Fatal(err)
	}
	accounting := &pdsAccounting{actor: rig.did, operation: operation, entries: map[string]relaystore.PDSAccountingEntry{recipients[0]: rows[0]}}
	if err := accept(accounting); err != nil {
		t.Fatalf("first attempt without enforcement: %v", err)
	}
	rows, err = rig.store.PreparePDSAccounting(ctx, rig.did, operation, 2, recipients)
	if err != nil {
		t.Fatal(err)
	}
	msgID := rows[0].MessageID
	if msgID == 0 {
		t.Fatal("first attempt did not persist a message row")
	}
	msgPath := filepath.Join(spoolDir, fmt.Sprintf("%d.msg", msgID))
	if _, err := os.Stat(msgPath); err != nil {
		t.Fatalf("spool copy after first attempt: %v", err)
	}

	// Enforcement turns on with no credits. The retry reuses the queued row,
	// records its batch membership, and is then rejected by the budget.
	rig.h.creditPolicy = &relaystore.CreditPolicy{Enforce: true}
	setSubmissionCohort(t, rig, 1, relaystore.CreditBudgetAccount{DID: rig.did, Enforced: true, SpendableCredits: 0})
	accounting.entries[recipients[0]] = rows[0]
	if err := accept(accounting); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("unfunded retry: %v, want ErrInsufficientCredits", err)
	}
	assertReusedRowIntact := func(stage string) {
		t.Helper()
		if msg, err := rig.store.GetMessage(ctx, msgID); err != nil || msg == nil {
			t.Fatalf("%s: queued row %d = %v, %v; want kept", stage, msgID, msg, err)
		}
		if _, err := os.Stat(msgPath); err != nil {
			t.Fatalf("%s: spool copy: %v", stage, err)
		}
		var bound int
		if err := store.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM pds_submission_accounting WHERE message_id = ?`, msgID).Scan(&bound); err != nil {
			t.Fatal(err)
		}
		if bound != 1 {
			t.Fatalf("%s: accounting bindings = %d, want 1", stage, bound)
		}
	}
	// The rejection removed its own membership, so startup cleanup has
	// nothing to act on.
	if err := rig.store.CleanupUnacceptedCreditBatchMessages(ctx); err != nil {
		t.Fatal(err)
	}
	assertReusedRowIntact("after rejected retry")

	// Crash case: the membership was recorded, then the process died before
	// the rejection cleanup ran. Cleanup must drop only that membership for a
	// reused row, never the row or its accounting binding.
	if err := rig.store.RecordCreditBatchMessage(ctx, msgID, "msg_crash_reused"); err != nil {
		t.Fatal(err)
	}
	if err := rig.store.CleanupUnacceptedCreditBatchMessages(ctx); err != nil {
		t.Fatal(err)
	}
	assertReusedRowIntact("after crash cleanup")
	var memberships int
	if err := store.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_batch_messages WHERE message_row_id = ?`, msgID).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if memberships != 0 {
		t.Fatalf("batch memberships after crash cleanup = %d, want 0", memberships)
	}
}
