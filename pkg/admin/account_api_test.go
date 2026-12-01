// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// testAccountAPI uses an in-memory store without DNS or label-checker dependencies.
func testAccountAPI(t *testing.T) (*API, *relaystore.Store) {
	t.Helper()
	store := preparedAdminStore(t)

	api := NewComplete(store, "test-admin-token", "atmos.email", nil, nil)
	return api, store
}

func authedRequest(method, path string, body []byte) *http.Request {
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer test-admin-token")
	return r
}

// Stored member fields must round-trip through the private JSON API.
func TestAccountAPI_GetMember_HappyPath(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Contact email uses SetPendingEmail/verification; compare only the inserted fields here.
	want := &relaystore.Member{
		DID:         "did:plc:abc123",
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := relaystoretest.InsertMember(ctx, store, want); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/did:plc:abc123", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got relaystore.Member
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.DID != want.DID {
		t.Errorf("DID = %q, want %q", got.DID, want.DID)
	}
	if got.Status != want.Status {
		t.Errorf("Status = %q, want %q", got.Status, want.Status)
	}
	if got.HourlyLimit != want.HourlyLimit {
		t.Errorf("HourlyLimit = %d, want %d", got.HourlyLimit, want.HourlyLimit)
	}
	if got.DailyLimit != want.DailyLimit {
		t.Errorf("DailyLimit = %d, want %d", got.DailyLimit, want.DailyLimit)
	}
	// Timestamps round-trip with one-second granularity (we truncated
	// above so the comparison is exact).
	if !got.CreatedAt.Equal(want.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, want.CreatedAt)
	}
}

// GetMember on an unknown DID returns 404 with the sentinel JSON body.
// The client adapter relies on this exact shape to map back to nil,nil.
func TestAccountAPI_GetMember_NotFound(t *testing.T) {
	api, _ := testAccountAPI(t)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/did:plc:nope", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var er errorResponse
	if err := json.NewDecoder(w.Body).Decode(&er); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if er.Error != sentinelMemberNotFoundKey {
		t.Errorf("error key = %q, want %q", er.Error, sentinelMemberNotFoundKey)
	}
}

// Every tested endpoint must reject a missing admin bearer token.
func TestAccountAPI_RequiresAuth(t *testing.T) {
	api, _ := testAccountAPI(t)

	paths := []struct{ method, path string }{
		{http.MethodGet, "/admin/account/member/did:plc:test"},
		{http.MethodGet, "/admin/account/member/did:plc:test/domains"},
		{http.MethodGet, "/admin/account/domain/example.com"},
		{http.MethodGet, "/admin/account/pending-enrollment/sometoken"},
		{http.MethodPost, "/admin/account/member/did:plc:test/verify-email"},
		{http.MethodPost, "/admin/account/member/did:plc:test/pending-email"},
		{http.MethodGet, "/admin/account/member/did:plc:test/sent-emails"},
	}
	for _, p := range paths {
		t.Run(p.method+" "+p.path, func(t *testing.T) {
			req := httptest.NewRequest(p.method, p.path, nil)
			// Deliberately no Authorization header.
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}

// Sent-message envelope metadata must round-trip newest first for adminclient.
func TestAccountAPI_SentEmails_HappyPath(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	did := "did:plc:sentadmin"

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	for i, age := range []time.Duration{2 * time.Hour, time.Hour} {
		if _, err := store.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: "me@mine.test", ToAddr: "to@dst.test",
			MessageID: "<msg-" + string(rune('a'+i)) + "@mine>",
			Status:    relaystore.MsgSent, SMTPCode: 250,
			CreatedAt: now.Add(-age),
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+did+"/sent-emails?limit=10&offset=0", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got []relaystore.Message
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d messages, want 2; body=%s", len(got), w.Body.String())
	}
	if !got[0].CreatedAt.After(got[1].CreatedAt) {
		t.Errorf("messages not newest-first: got[0]=%v got[1]=%v", got[0].CreatedAt, got[1].CreatedAt)
	}
	for _, m := range got {
		if m.MemberDID != did {
			t.Errorf("message member_did = %q, want %q (DID scoping)", m.MemberDID, did)
		}
	}
}

// An unknown DID with no messages returns an empty JSON array (not
// null), so the adminclient decodes a non-nil empty slice.
func TestAccountAPI_SentEmails_EmptyIsArray(t *testing.T) {
	api, _ := testAccountAPI(t)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:nobody/sent-emails", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if got := bytes.TrimSpace(w.Body.Bytes()); string(got) != "[]" {
		t.Errorf("body = %q, want []", string(got))
	}
}

// Keyset pages must preserve ordering, cursor shape and DID isolation for adminclient.
func TestAccountAPI_MemberEvents_HappyPath(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	did := "did:plc:eventadmin"
	other := "did:plc:othermember"
	now := time.Now().UTC().Truncate(time.Second)

	// Three events for `did`, newest-first by event_timestamp; one stray
	// event for `other` that must NEVER appear (DID scoping).
	for i, age := range []time.Duration{2 * time.Hour, time.Hour, 30 * time.Minute} {
		off := int64(100 + i)
		if err := store.InsertRelayEvent(ctx, &relaystore.RelayEvent{
			ActionID: off, KafkaOffset: off,
			IngestedAt: now, EventTimestamp: now.Add(-age),
			ActionName: "relay_attempt", EventType: "relay_attempt",
			SenderDID: did, RecipientDomain: "dst.test",
			DeliveryStatus: "delivered",
		}); err != nil {
			t.Fatalf("InsertRelayEvent %d: %v", i, err)
		}
	}
	if err := store.InsertRelayEvent(ctx, &relaystore.RelayEvent{
		ActionID: 999, KafkaOffset: 999,
		IngestedAt: now, EventTimestamp: now,
		ActionName: "relay_attempt", EventType: "relay_attempt",
		SenderDID: other, RecipientDomain: "leak.test",
	}); err != nil {
		t.Fatalf("InsertRelayEvent other: %v", err)
	}

	// limit=2 → the store returns the 2 newest for `did`; the older 3rd
	// is on the next page, so the envelope's next_cursor is non-empty.
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+did+"/events?limit=2", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var resp eventsTwinResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	got := resp.Events
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2 (limit=2); body=%s", len(got), w.Body.String())
	}
	// There is an older 3rd event, so the page must advertise a next cursor.
	if resp.NextCursor == "" {
		t.Errorf("NextCursor = empty, want a token (there is an older page); body=%s", w.Body.String())
	}
	if !resp.HasMore {
		t.Errorf("HasMore = false, want true (there is an older page)")
	}
	// Newest-first ordering on (event_timestamp DESC, id DESC).
	if !got[0].EventTimestamp.After(got[1].EventTimestamp) {
		t.Errorf("events not newest-first: got[0]=%v got[1]=%v", got[0].EventTimestamp, got[1].EventTimestamp)
	}
	for _, e := range got {
		if e.SenderDID != did {
			t.Errorf("event sender_did = %q, want %q (DID scoping)", e.SenderDID, did)
		}
		if e.RecipientDomain == "leak.test" {
			t.Error("response leaked the other member's event — DID scoping broken")
		}
	}
}

// An unknown DID with no events returns an envelope whose events array is
// empty (not null) and next_cursor empty (no older page), so the adminclient
// decodes a non-nil empty slice — mirroring the sent-emails empty contract.
func TestAccountAPI_MemberEvents_EmptyIsArray(t *testing.T) {
	api, _ := testAccountAPI(t)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:nobody/events", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var resp eventsTwinResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Events == nil {
		t.Errorf("Events = nil, want a non-nil empty slice; body=%s", w.Body.String())
	}
	if len(resp.Events) != 0 {
		t.Errorf("Events length = %d, want 0; body=%s", len(resp.Events), w.Body.String())
	}
	if resp.NextCursor != "" {
		t.Errorf("NextCursor = %q, want empty (no older page)", resp.NextCursor)
	}
	if resp.HasMore {
		t.Errorf("HasMore = true, want false (no older page)")
	}
}

func TestAccountAPI_ListMemberDomains_Multiple(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: "did:plc:multi", Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	for _, d := range []string{"a.example.com", "b.example.com"} {
		if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
			Domain:       d,
			DID:          "did:plc:multi",
			APIKeyHash:   []byte("test-hash-" + d),
			DKIMRSAPriv:  []byte("test-rsa-key"),
			DKIMEdPriv:   []byte("test-ed-key"),
			DKIMSelector: "atmos1",
			CreatedAt:    now,
		}); err != nil {
			t.Fatalf("InsertMemberDomain %s: %v", d, err)
		}
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/did:plc:multi/domains", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got []relaystore.MemberDomain
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2; got=%+v", len(got), got)
	}
}

// Empty result is a 200 with [], not a 404. relaystore.Store returns
// an empty slice for "no domains"; that's a valid state, not an error.
func TestAccountAPI_ListMemberDomains_Empty(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: "did:plc:empty", Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/did:plc:empty/domains", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var got []relaystore.MemberDomain
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("len = %d, want 0", len(got))
	}
}

// GetMemberDomain returns 404 + sentinel for an unknown domain.
func TestAccountAPI_GetMemberDomain_NotFound(t *testing.T) {
	api, _ := testAccountAPI(t)

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/domain/notfound.example.com", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var er errorResponse
	_ = json.NewDecoder(w.Body).Decode(&er)
	if er.Error != sentinelMemberDomainNotFoundKey {
		t.Errorf("error = %q, want %q", er.Error, sentinelMemberDomainNotFoundKey)
	}
}

// Suppressions must round-trip newest first without including another member's rows.
func TestAccountAPI_Suppressions_HappyPath(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	did := "did:plc:supadmin"
	other := "did:plc:othermember"

	for _, d := range []string{did, other} {
		if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
			DID: d, Status: relaystore.StatusActive,
			HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("InsertMember %s: %v", d, err)
		}
	}
	// Seed A's suppressions (newest first when returned) plus B's, so the
	// cross-DID assertion that A's page never carries B's row is real.
	if err := store.InsertSuppression(ctx, did, "newest@dst.test", "list-unsubscribe-web"); err != nil {
		t.Fatalf("InsertSuppression newest: %v", err)
	}
	if err := store.InsertSuppression(ctx, did, "older@dst.test", "bounce"); err != nil {
		t.Fatalf("InsertSuppression older: %v", err)
	}
	if err := store.InsertSuppression(ctx, other, "only-for-b@dst.test", "list-unsubscribe-post"); err != nil {
		t.Fatalf("InsertSuppression other: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+did+"/suppressions?limit=10&offset=0", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got []relaystore.Suppression
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d suppressions, want 2; body=%s", len(got), w.Body.String())
	}
	if got[0].CreatedAt.Before(got[1].CreatedAt) {
		t.Errorf("suppressions not newest-first: got[0]=%v got[1]=%v", got[0].CreatedAt, got[1].CreatedAt)
	}
	// DID scoping: every row must belong to the requested member, never
	// the other member's seeded row.
	for _, s := range got {
		if s.MemberDID != did {
			t.Errorf("suppression member_did = %q, want %q (DID scoping)", s.MemberDID, did)
		}
		if s.RecipientAddr == "only-for-b@dst.test" {
			t.Errorf("response leaked another member's suppression (cross-DID): %+v", s)
		}
	}
}

// An unknown DID with no suppressions returns an empty JSON array (not
// null), so the adminclient decodes a non-nil empty slice. Mirrors the
// sent-emails empty-array contract.
func TestAccountAPI_Suppressions_EmptyIsArray(t *testing.T) {
	api, _ := testAccountAPI(t)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:nobody/suppressions", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if got := bytes.TrimSpace(w.Body.Bytes()); string(got) != "[]" {
		t.Errorf("body = %q, want []", string(got))
	}
}

// seedOwnershipMembers inserts two members (owner + attacker) and a single
// member_domain registered to the owner. Used by the cross-DID ownership
// tests below: the owner owns "victim.example.com"; the attacker does not.
// Returns (ownerDID, attackerDID, domain).
func seedOwnershipMembers(t *testing.T, store *relaystore.Store) (string, string, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	owner := "did:plc:owner1562"
	attacker := "did:plc:attacker1562"
	domain := "victim.example.com"
	for _, d := range []string{owner, attacker} {
		if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
			DID: d, Status: relaystore.StatusActive,
			HourlyLimit: 100, DailyLimit: 1000,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("InsertMember %s: %v", d, err)
		}
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain:       domain,
		DID:          owner,
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "atmos1",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	return owner, attacker, domain
}

// Matching (did, domain) passes the ownership gate and reaches the store,
// returning the deliverability bundle. Pin the happy path so the gate
// doesn't regress into blocking legitimate reads.
func TestAccountAPI_Deliverability_OwnershipPass(t *testing.T) {
	api, store := testAccountAPI(t)
	owner, _, domain := seedOwnershipMembers(t, store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Seed one sent message so the bundle is observably non-zero and
	// proves the store lookup actually ran (vs. an early-return zero).
	if _, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: owner, FromAddr: "me@" + domain, ToAddr: "to@dst.test",
		MessageID: "<d1@" + domain + ">", Status: relaystore.MsgSent, SMTPCode: 250,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+owner+"/deliverability?domain="+domain, nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got relaystore.DeliverabilityStoreData
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Sent14d != 1 {
		t.Errorf("Sent14d = %d, want 1 (store lookup must run on ownership pass)", got.Sent14d)
	}
}

// Cross-DID (did != domain owner) is blocked at the ownership gate: the
// store's GetDeliverability is never reached and the wire response is the
// enumeration-safe 404 + member-domain-not-found sentinel — byte-identical
// to the unregistered-domain case. The owner's deliverability data must NOT
// leak into the body.
func TestAccountAPI_Deliverability_CrossDIDBlocked(t *testing.T) {
	api, store := testAccountAPI(t)
	owner, attacker, domain := seedOwnershipMembers(t, store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	// Seed the OWNER's data; if the gate failed, this would leak to the
	// attacker's response.
	if _, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: owner, FromAddr: "me@" + domain, ToAddr: "to@dst.test",
		MessageID: "<leak@" + domain + ">", Status: relaystore.MsgSent, SMTPCode: 250,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+attacker+"/deliverability?domain="+domain, nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var er errorResponse
	if err := json.NewDecoder(w.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.Error != sentinelMemberDomainNotFoundKey {
		t.Errorf("error = %q, want %q", er.Error, sentinelMemberDomainNotFoundKey)
	}
	// The body must carry no deliverability payload — a leaked Sent14d>0
	// would mean the store Get* ran past the gate.
	if bytes.Contains(w.Body.Bytes(), []byte("Sent14d")) {
		t.Errorf("cross-DID response leaked deliverability data; body=%s", w.Body.String())
	}
}

// An unregistered domain (GetMemberDomain returns nil) returns the same 404
// + sentinel as the cross-DID case — the two are byte-identical on the wire.
func TestAccountAPI_Deliverability_UnregisteredDomain(t *testing.T) {
	api, _ := testAccountAPI(t)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:ghost/deliverability?domain=nowhere.example.com", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var er errorResponse
	if err := json.NewDecoder(w.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.Error != sentinelMemberDomainNotFoundKey {
		t.Errorf("error = %q, want %q", er.Error, sentinelMemberDomainNotFoundKey)
	}
}

// Matching (did, domain) passes the DMARC health ownership gate and reaches
// the store. Pin the happy path so the gate doesn't over-block.
func TestAccountAPI_DMARCHealth_OwnershipPass(t *testing.T) {
	api, store := testAccountAPI(t)
	owner, _, domain := seedOwnershipMembers(t, store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Seed one DMARC report so RecentReports is non-empty, proving the
	// store lookup ran and the ownership pass returns real data.
	if _, err := store.InsertDMARCReport(ctx, relaystore.DMARCReportRow{
		ReportID:      "google:1",
		OrgName:       "google",
		ReporterEmail: "dmarc@google.com",
		DateBegin:     now.Add(-time.Hour),
		DateEnd:       now,
		Domain:        domain,
		Policy:        "none",
		ADKIM:         "r",
		ASPF:          "r",
		IngestedAt:    now,
	}); err != nil {
		t.Fatalf("InsertDMARCReport: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+owner+"/dmarc?domain="+domain, nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got relaystore.DMARCHealthStoreData
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.RecentReports) != 1 {
		t.Errorf("RecentReports len = %d, want 1 (store lookup must run on ownership pass); body=%s",
			len(got.RecentReports), w.Body.String())
	}
}

// The domain-only report query must not expose the owner's reporter address
// or organization name to a different DID, including in the 404 response.
func TestAccountAPI_DMARCHealth_CrossDIDBlocked(t *testing.T) {
	api, store := testAccountAPI(t)
	_, attacker, domain := seedOwnershipMembers(t, store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	// Seed the OWNER's report; if the gate failed, the attacker would
	// read this reporter email + org name.
	if _, err := store.InsertDMARCReport(ctx, relaystore.DMARCReportRow{
		ReportID:      "google:secret",
		OrgName:       "google-secret-org",
		ReporterEmail: "leak-victim@google.com",
		DateBegin:     now.Add(-time.Hour),
		DateEnd:       now,
		Domain:        domain,
		Policy:        "none",
		ADKIM:         "r",
		ASPF:          "r",
		IngestedAt:    now,
	}); err != nil {
		t.Fatalf("InsertDMARCReport: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/"+attacker+"/dmarc?domain="+domain, nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var er errorResponse
	if err := json.NewDecoder(w.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.Error != sentinelMemberDomainNotFoundKey {
		t.Errorf("error = %q, want %q", er.Error, sentinelMemberDomainNotFoundKey)
	}
	// The owner's DMARC reporter email + org name must NOT appear in the
	// cross-DID 404 body — that's exactly the leak the gate prevents.
	body := w.Body.String()
	if strings.Contains(body, "leak-victim@google.com") {
		t.Errorf("cross-DID response leaked DMARC reporter email; body=%s", body)
	}
	if strings.Contains(body, "google-secret-org") {
		t.Errorf("cross-DID response leaked DMARC org name; body=%s", body)
	}
}

// Unregistered domain on the DMARC health path returns the same 404 +
// sentinel as the cross-DID case — byte-identical, enumeration-safe.
func TestAccountAPI_DMARCHealth_UnregisteredDomain(t *testing.T) {
	api, _ := testAccountAPI(t)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:ghost/dmarc?domain=nowhere.example.com", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", w.Code, w.Body.String())
	}
	var er errorResponse
	if err := json.NewDecoder(w.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.Error != sentinelMemberDomainNotFoundKey {
		t.Errorf("error = %q, want %q", er.Error, sentinelMemberDomainNotFoundKey)
	}
}

// The 404 envelopes for cross-DID and unregistered are byte-identical, so
// a caller can't tell "domain belongs to someone else" from "domain isn't
// registered" — the enumeration-safety contract is pinned by
// requireDomainOwnership.
func TestAccountAPI_OwnershipGate_404ByteIdentical(t *testing.T) {
	api, store := testAccountAPI(t)
	owner, attacker, domain := seedOwnershipMembers(t, store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := store.InsertMessage(ctx, &relaystore.Message{
		MemberDID: owner, FromAddr: "me@" + domain, ToAddr: "to@dst.test",
		MessageID: "<x@" + domain + ">", Status: relaystore.MsgSent, SMTPCode: 250,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}

	cross := httptest.NewRecorder()
	api.ServeHTTP(cross, authedRequest(http.MethodGet,
		"/admin/account/member/"+attacker+"/deliverability?domain="+domain, nil))
	unreg := httptest.NewRecorder()
	api.ServeHTTP(unreg, authedRequest(http.MethodGet,
		"/admin/account/member/did:plc:ghost/deliverability?domain=nowhere.example.com", nil))

	if cross.Code != unreg.Code {
		t.Errorf("status mismatch: cross=%d unreg=%d", cross.Code, unreg.Code)
	}
	if !bytes.Equal(cross.Body.Bytes(), unreg.Body.Bytes()) {
		t.Errorf("404 envelopes differ (enumeration leak):\ncross=%s\nunreg=%s",
			cross.Body.String(), unreg.Body.String())
	}
}

// seedAliasMember inserts a member + a verified member domain so the
// alias create ownership gate passes for (did, domain).
func seedAliasMember(t *testing.T, store *relaystore.Store, did, domain string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "atmos1",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
}

// GET lists the member's aliases (including seeded rows).
func TestAccountAPI_MemberAliases_GET_List(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:aliaslist1"
	const domain = "mine.example.com"
	seedAliasMember(t, store, did, domain)
	ctx := context.Background()
	if _, err := relaystoretest.CreateAlias(ctx, store, did, "shop", domain, "me@real.example"); err != nil {
		t.Fatalf("seed alias: %v", err)
	}
	if _, err := relaystoretest.CreateAlias(ctx, store, did, "news", domain, "news@real.example"); err != nil {
		t.Fatalf("seed alias 2: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/"+did+"/aliases", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var rows []relaystore.Alias
	if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("len = %d, want 2", len(rows))
	}
}

// GET on a member with no aliases returns an empty JSON array, not null.
func TestAccountAPI_MemberAliases_GET_EmptyIsArray(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:aliasempty1"
	seedAliasMember(t, store, did, "mine.example.com")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/"+did+"/aliases", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var rows []relaystore.Alias
	if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rows == nil || len(rows) != 0 {
		t.Errorf("rows = %v, want empty non-nil slice", rows)
	}
}

// Both alias collection methods must reject a missing admin bearer token.
func TestAccountAPI_MemberAliases_RequiresAuth(t *testing.T) {
	api, _ := testAccountAPI(t)
	const did = "did:plc:aliasauth1"

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/account/member/" + did + "/aliases"},
		{http.MethodPost, "/admin/account/member/" + did + "/aliases"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			// Deliberately no Authorization header.
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}

// seedRouteMember inserts a member + a verified member domain + a webhook
// endpoint so the route create ownership + endpoint checks pass.
func seedRouteMember(t *testing.T, store *relaystore.Store, did, domain string) int64 {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		Domain:       domain,
		DID:          did,
		APIKeyHash:   []byte("hash"),
		DKIMRSAPriv:  []byte("rsa"),
		DKIMEdPriv:   []byte("ed"),
		DKIMSelector: "atmos1",
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	epID, _, err := store.CreateInboundWebhookEndpoint(ctx, &relaystore.InboundWebhookEndpoint{
		OwnerDID:    did,
		URL:         "https://hooks.example/inbound",
		PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	if err != nil {
		t.Fatalf("CreateInboundWebhookEndpoint: %v", err)
	}
	return epID
}

func TestAccountAPI_MemberInboundRoutes_GET_List(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:routelist1"
	const domain = "mine.example.com"
	epID := seedRouteMember(t, store, did, domain)
	ctx := context.Background()
	if _, err := relaystoretest.CreateInboundRoute(ctx, store, &relaystore.InboundRoute{
		OwnerDID: did, MatchLocalpart: "shop", MatchDomain: domain, WebhookEndpointID: epID,
	}); err != nil {
		t.Fatalf("seed route 1: %v", err)
	}
	if _, err := relaystoretest.CreateInboundRoute(ctx, store, &relaystore.InboundRoute{
		OwnerDID: did, MatchLocalpart: "news", MatchDomain: domain, WebhookEndpointID: epID,
	}); err != nil {
		t.Fatalf("seed route 2: %v", err)
	}

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/"+did+"/inbound-routes", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var rows []*relaystore.InboundRoute
	if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("len = %d, want 2", len(rows))
	}
}

func TestAccountAPI_MemberInboundRoutes_GET_EmptyIsArray(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:routeempty1"
	seedRouteMember(t, store, did, "mine.example.com")

	w := httptest.NewRecorder()
	api.ServeHTTP(w, authedRequest(http.MethodGet, "/admin/account/member/"+did+"/inbound-routes", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var rows []*relaystore.InboundRoute
	if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rows == nil || len(rows) != 0 {
		t.Errorf("rows = %v, want empty non-nil slice", rows)
	}
}

func TestAccountAPI_MemberInboundRoutes_RequiresAuth(t *testing.T) {
	api, _ := testAccountAPI(t)
	const did = "did:plc:routeauth1"

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/account/member/" + did + "/inbound-routes"},
		{http.MethodPost, "/admin/account/member/" + did + "/inbound-routes"},
		{http.MethodPatch, "/admin/account/member/" + did + "/inbound-routes/1"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			// Deliberately no Authorization header.
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
		})
	}
}
