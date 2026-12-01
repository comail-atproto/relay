// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// RFC 8058 header deduplication regression tests (chainlink #1675).
//
// Bulk/broadcast mail currently always prepends Comail's per-recipient
// List-Unsubscribe + List-Unsubscribe-Post headers, even when the sender
// already supplied their own. That produces duplicate headers and pairs
// Comail's token/marker with an unverified sender URL.
//
// The fix: if EITHER List-Unsubscribe OR List-Unsubscribe-Post already
// exists in the message headers, preserve the sender's headers and inject
// NEITHER Comail header. Suppression-list enforcement stays enabled for
// bulk/broadcast regardless.
//
// These tests exercise the shared AcceptWithOutcomes pipeline (used by
// SMTP DATA, HTTP /v1/send, and XRPC) to pin the dedup behavior.
// Enqueued messages are inspected via the durable relay.Spool API
// (LoadAll) rather than a production queue accessor.

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// rfc8058TestRig wraps sendAPITestRig with an unsubscriber and a
// spool-backed queue so tests can inspect enqueued message data via
// the durable Spool.LoadAll() API.
type rfc8058TestRig struct {
	*sendAPITestRig
	spool *relay.Spool
}

// newRFC8058TestRig creates a fully-pipelined rig with an unsubscriber
// wired (so bulk/broadcast messages get Comail List-Unsubscribe headers
// injected) and a spool attached to the queue (so enqueued messages
// are persisted to disk and inspectable via LoadAll).
func newRFC8058TestRig(t *testing.T) *rfc8058TestRig {
	t.Helper()
	rig := newSendAPITestRig(t).withPipeline(t)

	// Wire up unsubscriber so the requiresUnsub code path is active.
	unsubKey := make([]byte, 32)
	for i := range unsubKey {
		unsubKey[i] = byte(i)
	}
	rig.h.unsubscriber = relay.NewUnsubscriber(unsubKey, rig.store, "https://unsub.test")

	// Attach a spool so every Enqueue writes to disk. LoadAll()
	// recovers the entries for inspection without needing a
	// production queue accessor.
	sp := relay.NewSpool(t.TempDir())
	rig.h.queue.SetSpool(sp)

	return &rfc8058TestRig{sendAPITestRig: rig, spool: sp}
}

// spooledEntries loads all entries from the rig's spool, failing the
// test on error.
func (r *rfc8058TestRig) spooledEntries(t *testing.T) []*relay.QueueEntry {
	t.Helper()
	entries, err := r.spool.LoadAll()
	if err != nil {
		t.Fatalf("spool.LoadAll: %v", err)
	}
	return entries
}

// countHeaderOccurrences counts how many header lines in the raw message
// match the given header name (case-insensitive). Only scans headers —
// stops at the first blank line (header/body boundary). Handles both
// CRLF and LF line endings.
func countHeaderOccurrences(data []byte, name string) int {
	s := string(data)
	lowerName := strings.ToLower(name) + ":"

	var headers string
	if idx := strings.Index(s, "\r\n\r\n"); idx >= 0 {
		headers = s[:idx]
	} else if idx := strings.Index(s, "\n\n"); idx >= 0 {
		headers = s[:idx]
	} else {
		headers = s
	}

	count := 0
	for _, line := range strings.Split(headers, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), lowerName) {
			count++
		}
	}
	return count
}

// lookupAuthMember performs the same Lookup → AuthMember construction
// that HandleSendAPI does, so tests can call AcceptWithOutcomes directly.
func lookupAuthMember(t *testing.T, rig *sendAPITestRig) *relay.AuthMember {
	t.Helper()
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if mwd == nil || len(mwd.Domains) == 0 {
		t.Fatal("Lookup returned nil/empty member")
	}
	matched := mwd.Domains[0]
	return &relay.AuthMember{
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
}

// TestRFC8058Dedup_SenderHasBothHeaders_NoComailInjection verifies that
// when a bulk message already has BOTH List-Unsubscribe and
// List-Unsubscribe-Post headers from the sender, Comail does NOT inject
// its own per-recipient headers. The sender's pair is preserved as-is.
//
// Pre-fix: Comail always injects, producing duplicate List-Unsubscribe
// and List-Unsubscribe-Post headers.
func TestRFC8058Dedup_SenderHasBothHeaders_NoComailInjection(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"List-Unsubscribe: <https://sender.example/unsub?id=42>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (sender's only, no Comail duplicate)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (sender's only, no Comail duplicate)", lupCount)
	}
	if !strings.Contains(string(data), "sender.example/unsub") {
		t.Error("sender's List-Unsubscribe URL not found in output — sender headers were stripped or replaced")
	}
}

// TestRFC8058Dedup_SenderHasOnlyListUnsubscribe_NoComailInjection
// verifies that if EITHER header exists (here: only List-Unsubscribe,
// no List-Unsubscribe-Post), Comail still injects NEITHER. The sender
// owns the pair and is responsible for a valid RFC 8058 combination.
func TestRFC8058Dedup_SenderHasOnlyListUnsubscribe_NoComailInjection(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"List-Unsubscribe: <mailto:unsub@sender.example>",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (sender's only)", luCount)
	}
	if lupCount != 0 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 0 (neither Comail header should be injected)", lupCount)
	}
}

// TestRFC8058Dedup_SenderHasOnlyListUnsubscribePost_NoComailInjection
// verifies the symmetric case: only List-Unsubscribe-Post exists (no
// List-Unsubscribe). Comail still injects NEITHER header.
func TestRFC8058Dedup_SenderHasOnlyListUnsubscribePost_NoComailInjection(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 0 {
		t.Errorf("List-Unsubscribe count = %d, want 0 (neither Comail header should be injected)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (sender's only)", lupCount)
	}
}

// TestRFC8058Dedup_NoSenderHeaders_ComailInjects is the regression
// guard: when neither header exists, Comail must still inject exactly
// one per-recipient pair (current behavior preserved).
func TestRFC8058Dedup_NoSenderHeaders_ComailInjects(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (Comail injection)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (Comail injection)", lupCount)
	}
	if !strings.Contains(string(data), "unsub.test/u/") {
		t.Error("Comail unsubscribe URL not found in output — injection was skipped when it shouldn't be")
	}
}

// TestRFC8058Dedup_Untagged_NoComailInjection verifies that untagged
// (no category) messages are byte-for-byte unchanged: no Comail
// List-Unsubscribe injection regardless of sender headers.
func TestRFC8058Dedup_Untagged_NoComailInjection(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: receipt",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 0 {
		t.Errorf("List-Unsubscribe count = %d, want 0 (untagged: no injection)", luCount)
	}
	if lupCount != 0 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 0 (untagged: no injection)", lupCount)
	}
}

// TestRFC8058Dedup_HTTPSendAPI_CustomHeaderSurvives verifies the HTTP
// Send API path: a bulk send with custom List-Unsubscribe header in the
// `headers` field survives buildRFC5322 and the dedup logic prevents
// Comail from injecting a duplicate.
func TestRFC8058Dedup_HTTPSendAPI_CustomHeaderSurvives(t *testing.T) {
	rig := newRFC8058TestRig(t)

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"newsletter","text":"body","category":"bulk","headers":{"List-Unsubscribe":"<https://sender.example/unsub?id=99>","List-Unsubscribe-Post":"List-Unsubscribe=One-Click"}}`

	rec := httptest.NewRecorder()
	req := authedRequest(rig.sendAPITestRig, body)
	rig.h.HandleSendAPI(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (sender's custom header, no Comail duplicate)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (sender's custom header, no Comail duplicate)", lupCount)
	}
	if !strings.Contains(string(data), "sender.example/unsub") {
		t.Error("sender's custom List-Unsubscribe URL not found in output")
	}
}

// TestRFC8058Dedup_CaseInsensitiveHeaderName verifies that header name
// matching is case-insensitive per RFC 5322: "LIST-UNSUBSCRIBE:" and
// "list-unsubscribe-post:" are recognized as sender-provided headers.
func TestRFC8058Dedup_CaseInsensitiveHeaderName(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"LIST-UNSUBSCRIBE: <https://sender.example/unsub>",
		"list-unsubscribe-post: List-Unsubscribe=One-Click",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (case-insensitive match, sender's only)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (case-insensitive match, sender's only)", lupCount)
	}
}

// TestRFC8058Dedup_LFOnlyLineEndings verifies that LF-only line endings
// (valid in some SMTP pipelines) are recognized for header presence
// detection.
func TestRFC8058Dedup_LFOnlyLineEndings(t *testing.T) {
	rig := newRFC8058TestRig(t)

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"List-Unsubscribe: <https://sender.example/unsub>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"",
		"body",
	}, "\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))
	if err != nil {
		t.Fatalf("AcceptWithOutcomes: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].Err != nil {
		t.Fatalf("expected 1 successful outcome, got %+v", outcomes)
	}

	entries := rig.spooledEntries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 spooled entry, got %d", len(entries))
	}

	data := entries[0].Data
	luCount := countHeaderOccurrences(data, "List-Unsubscribe")
	lupCount := countHeaderOccurrences(data, "List-Unsubscribe-Post")

	if luCount != 1 {
		t.Errorf("List-Unsubscribe count = %d, want 1 (LF-only, sender's only)", luCount)
	}
	if lupCount != 1 {
		t.Errorf("List-Unsubscribe-Post count = %d, want 1 (LF-only, sender's only)", lupCount)
	}
}

// TestRFC8058Dedup_SuppressionStillEnforced verifies the safety
// invariant: even when sender-provided unsubscribe headers take
// precedence (Comail injects neither), suppression-list enforcement
// remains active for tagged bulk/broadcast mail. A recipient already
// in the suppression list must be dropped — no spooled entry, and the
// batch must return a 550 error when ALL recipients are suppressed.
func TestRFC8058Dedup_SuppressionStillEnforced(t *testing.T) {
	rig := newRFC8058TestRig(t)

	// Pre-suppress the recipient.
	if err := rig.store.InsertSuppression(
		t.Context(), rig.did, "bob@example.test", "list-unsubscribe-post",
	); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	msg := strings.Join([]string{
		"From: alice@" + rig.domain,
		"To: bob@example.test",
		"Subject: newsletter",
		"X-Atmos-Category: bulk",
		"List-Unsubscribe: <https://sender.example/unsub?id=42>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"",
		"body",
	}, "\r\n")

	authMember := lookupAuthMember(t, rig.sendAPITestRig)
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), authMember, "alice@"+rig.domain,
		[]string{"bob@example.test"}, []byte(msg))

	// All recipients suppressed → exact permanent SMTP rejection.
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("all-suppressed rejection = %v; want a 550 SMTPError", err)
	}

	// No spooled entry — the suppressed recipient was dropped before
	// the per-recipient enqueue loop.
	entries := rig.spooledEntries(t)
	if len(entries) != 0 {
		t.Errorf("expected 0 spooled entries (suppressed recipient dropped), got %d", len(entries))
	}

	// Outcomes should be empty (the error short-circuits before
	// per-recipient outcomes are collected).
	if len(outcomes) != 0 {
		t.Errorf("expected 0 outcomes, got %d", len(outcomes))
	}
}
