// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// Use a unique Kafka offset for each seeded event.
func seedEventForDID(t *testing.T, store *relaystore.Store, kafkaOffset int64, did, actionName, deliveryStatus string, ts time.Time) {
	t.Helper()
	code := 250
	if err := store.InsertRelayEvent(context.Background(), &relaystore.RelayEvent{
		ActionID:           kafkaOffset,
		KafkaOffset:        kafkaOffset,
		IngestedAt:         ts,
		EventTimestamp:     ts,
		ActionName:         actionName,
		EventType:          actionName,
		SenderDID:          did,
		SenderDomain:       "send.example.test",
		RecipientDomain:    "gmail.com",
		SMTPCode:           &code,
		DeliveryStatus:     deliveryStatus,
		RejectReason:       "internal-reject-reason-should-not-leak",
		ContentFingerprint: "fingerprintshouldnotleak",
		Verdicts:           []string{"reject"},
		LabelsApplied:      []string{"SenderDID/trusted_sender/1"},
		Raw:                `{"secret":"raw-should-not-leak"}`,
	}); err != nil {
		t.Fatalf("InsertRelayEvent offset=%d: %v", kafkaOffset, err)
	}
}

func eventsRequest(rig *sendAPITestRig, rawQuery string) *http.Request {
	url := "/v1/events?did=" + rig.did
	if rawQuery != "" {
		url += "&" + rawQuery
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+rig.apiKey)
	return req
}

type eventsAPIResponse struct {
	Events []struct {
		ID              string `json:"id"`
		Type            string `json:"type"`
		Timestamp       string `json:"timestamp"`
		Domain          string `json:"domain"`
		RecipientDomain string `json:"recipientDomain"`
		SMTPCode        *int   `json:"smtpCode"`
	} `json:"events"`
	NextCursor *string `json:"nextCursor"`
}

func TestEventsAPI_NonGET405(t *testing.T) {
	rig := newSendAPITestRig(t)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(m, "/v1/events?did="+rig.did, nil)
		req.Header.Set("Authorization", "Bearer "+rig.apiKey)
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: status=%d, want 405", m, rec.Code)
		}
	}
}

func TestEventsAPI_AuthContract(t *testing.T) {
	rig := newSendAPITestRig(t)
	cases := []struct {
		name       string
		mutate     func(*http.Request)
		wantStatus int
		wantCode   string
	}{
		{"missing DID", func(r *http.Request) { r.URL.RawQuery = "" }, http.StatusBadRequest, "AUTH_REQUIRED"},
		{"invalid DID", func(r *http.Request) { r.URL.RawQuery = "did=not-a-did" }, http.StatusBadRequest, "INVALID_REQUEST"},
		{"missing Authorization", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized, "AUTH_REQUIRED"},
		{"wrong API key", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong-key-totally-bogus-000000") }, http.StatusUnauthorized, "AUTH_FAILED"},
		{"unknown DID", func(r *http.Request) {
			r.URL.RawQuery = "did=did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"
		}, http.StatusUnauthorized, "AUTH_FAILED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := eventsRequest(rig, "")
			tc.mutate(req)
			rec := httptest.NewRecorder()
			rig.h.HandleEventsAPI(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("status=%d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := decodeError(rec.Body.Bytes()).Code; got != tc.wantCode {
				t.Errorf("code=%q, want %q", got, tc.wantCode)
			}
		})
	}
}

func TestEventsAPI_MemberScoping(t *testing.T) {
	rig := newSendAPITestRig(t)
	base := time.Now().UTC().Truncate(time.Second)

	const didB = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	hashB, err := relay.HashAPIKey("member-b-key-not-a-real-token-32")
	if err != nil {
		t.Fatal(err)
	}
	dkimB, err := relay.GenerateDKIMKeys("atmos20260101")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	rsaB, err := x509.MarshalPKCS8PrivateKey(dkimB.RSAPriv)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	edB, err := x509.MarshalPKCS8PrivateKey(dkimB.EdPriv)
	if err != nil {
		t.Fatalf("marshal Ed25519: %v", err)
	}
	if err := relaystoretest.EnrollMember(t.Context(), rig.store, &relaystore.Member{
		DID: didB, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000,
	}, &relaystore.MemberDomain{
		DID: didB, Domain: "b.example.test", APIKeyHash: hashB,
		DKIMRSAPriv: rsaB, DKIMEdPriv: edB, DKIMSelector: "atmos20260101",
	}); err != nil {
		t.Fatalf("EnrollMember B: %v", err)
	}

	seedEventForDID(t, rig.store, 1, rig.did, "delivery_result", "sent", base)
	seedEventForDID(t, rig.store, 2, didB, "delivery_result", "sent", base)
	seedEventForDID(t, rig.store, 3, didB, "complaint_received", "", base)

	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, eventsRequest(rig, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp eventsAPIResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Events) != 1 {
		t.Fatalf("member A saw %d events, want 1 — CROSS-TENANT LEAK risk (body=%s)", len(resp.Events), rec.Body.String())
	}
	if resp.Events[0].Domain != "send.example.test" {
		t.Errorf("event domain=%q, want member A's domain", resp.Events[0].Domain)
	}
}

func TestEventsAPI_NoInternalFieldLeak(t *testing.T) {
	rig := newSendAPITestRig(t)
	base := time.Now().UTC().Truncate(time.Second)
	seedEventForDID(t, rig.store, 1, rig.did, "delivery_result", "sent", base)

	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, eventsRequest(rig, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, banned := range []string{
		"fingerprint", "raw-should-not-leak", "internal-reject-reason",
		"labels", "trusted_sender", "kafka", "verdict", "reject",
		"action_name", "actionName", "delivery_status", "deliveryStatus",
	} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(banned)) {
			t.Errorf("internal token %q leaked into output: %s", banned, body)
		}
	}
}

func TestEventsAPI_PublicTypeMapping(t *testing.T) {
	rig := newSendAPITestRig(t)
	base := time.Now().UTC().Truncate(time.Second)
	seedEventForDID(t, rig.store, 1, rig.did, "delivery_result", "sent", base.Add(-3*time.Minute))
	seedEventForDID(t, rig.store, 2, rig.did, "delivery_result", "bounced", base.Add(-2*time.Minute))
	seedEventForDID(t, rig.store, 3, rig.did, "complaint_received", "", base.Add(-1*time.Minute))
	// Seed an internal event to ensure public selectors exclude it.
	seedEventForDID(t, rig.store, 4, rig.did, "relay_attempt", "sent", base)

	cases := []struct {
		query    string
		wantLen  int
		wantType string
	}{
		{"", 3, ""},
		{"type=message.delivered", 1, "message.delivered"},
		{"type=message.bounced", 1, "message.bounced"},
		{"type=message.complained", 1, "message.complained"},
		{"type=domain.verified", 0, ""}, // valid vocab, none seeded here
	}
	for _, tc := range cases {
		t.Run("q="+tc.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rig.h.HandleEventsAPI(rec, eventsRequest(rig, tc.query))
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
			var resp eventsAPIResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(resp.Events) != tc.wantLen {
				t.Fatalf("got %d events, want %d (body=%s)", len(resp.Events), tc.wantLen, rec.Body.String())
			}
			if tc.wantType != "" && resp.Events[0].Type != tc.wantType {
				t.Errorf("type=%q, want %q", resp.Events[0].Type, tc.wantType)
			}
		})
	}
}

func TestEventsAPI_UnknownType400(t *testing.T) {
	rig := newSendAPITestRig(t)
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, eventsRequest(rig, "type=messae.bounced"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", rec.Code)
	}
	if got := decodeError(rec.Body.Bytes()).Code; got != "INVALID_REQUEST" {
		t.Errorf("code=%q, want INVALID_REQUEST", got)
	}
}

func TestEventsAPI_MalformedCursor(t *testing.T) {
	rig := newSendAPITestRig(t)
	for _, cursor := range []string{
		"not-base64!!!",
		"YWJjZGVm",            // valid base64, no pipe
		"MjAyNi0wMS0wMXxhYmM", // base64 of "2026-01-01|abc" — bad id
	} {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, eventsRequest(rig, "cursor="+cursor))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("cursor=%q: status=%d, want 400", cursor, rec.Code)
		}
	}
}

func TestEventsAPI_InvalidSince400(t *testing.T) {
	rig := newSendAPITestRig(t)
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, eventsRequest(rig, "since=not-a-timestamp"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", rec.Code)
	}
}

func TestEventsAPI_InvalidLimit400(t *testing.T) {
	rig := newSendAPITestRig(t)
	for _, v := range []string{"abc", "0", "-5"} {
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, eventsRequest(rig, "limit="+v))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("limit=%q: status=%d, want 400", v, rec.Code)
		}
	}
}

func TestEventsAPI_CursorPaginationTerminates(t *testing.T) {
	rig := newSendAPITestRig(t)
	base := time.Now().UTC().Truncate(time.Second)
	const total = 5
	for i := 0; i < total; i++ {
		seedEventForDID(t, rig.store, int64(i+1), rig.did, "delivery_result", "sent", base.Add(time.Duration(i)*time.Minute))
	}

	seen := map[string]int{}
	cursor := ""
	pages := 0
	for {
		pages++
		if pages > 50 {
			t.Fatal("pagination did not terminate")
		}
		q := "limit=2"
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, eventsRequest(rig, q))
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d status=%d", pages, rec.Code)
		}
		var resp eventsAPIResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, e := range resp.Events {
			seen[e.ID]++
		}
		if resp.NextCursor == nil {
			break
		}
		cursor = *resp.NextCursor
	}
	if len(seen) != total {
		t.Errorf("saw %d distinct events, want %d", len(seen), total)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("event %s seen %d times, want 1", id, n)
		}
	}
}

func TestEventsAPI_EmptyEventsIsArray(t *testing.T) {
	rig := newSendAPITestRig(t)
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, eventsRequest(rig, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"events":[]`) {
		t.Errorf("events should encode as [], got: %s", body)
	}
	if !strings.Contains(body, `"nextCursor":null`) {
		t.Errorf("nextCursor should be null, got: %s", body)
	}
}

// seedDomainVerifiedForDID inserts the relay_events row shape the
// enrollment-completion transaction records when a member domain crosses
// into the verified state (relaystore.EnrollVerifiedMember): no recipient,
// no SMTP code, and a relay-local (negative) offset.
func seedDomainVerifiedForDID(t *testing.T, store *relaystore.Store, offset int64, did, domain string, ts time.Time) {
	t.Helper()
	if err := store.InsertRelayEvent(context.Background(), &relaystore.RelayEvent{
		KafkaOffset:    offset,
		IngestedAt:     ts,
		EventTimestamp: ts,
		ActionName:     relaystore.RelayEventDomainVerified,
		EventType:      relaystore.RelayEventDomainVerified,
		SenderDID:      did,
		SenderDomain:   domain,
		Raw:            `{"source":"enrollment"}`,
	}); err != nil {
		t.Fatalf("InsertRelayEvent domain_verified: %v", err)
	}
}

// TestEventsAPI_DomainVerifiedSurfaces pins the pull side of
// domain.verified: the row recorded when a domain becomes verified must be
// returned by the type filter and by the unfiltered stream, labelled with
// the public type, scoped to the member, and free of message-only fields.
func TestEventsAPI_DomainVerifiedSurfaces(t *testing.T) {
	rig := newSendAPITestRig(t)
	base := time.Now().UTC().Truncate(time.Second)
	seedEventForDID(t, rig.store, 1, rig.did, "delivery_result", "sent", base.Add(-time.Minute))
	seedDomainVerifiedForDID(t, rig.store, -1, rig.did, "verified.example.test", base)
	// Another member's verification must never leak across tenants.
	seedDomainVerifiedForDID(t, rig.store, -2, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "other.example.test", base)

	get := func(query string) (eventsAPIResponse, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		rig.h.HandleEventsAPI(rec, eventsRequest(rig, query))
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: status=%d, want 200 (body=%s)", query, rec.Code, rec.Body.String())
		}
		var resp eventsAPIResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp, rec.Body.String()
	}

	filtered, body := get("type=domain.verified")
	if len(filtered.Events) != 1 {
		t.Fatalf("type=domain.verified returned %d events, want 1 (body=%s)", len(filtered.Events), body)
	}
	ev := filtered.Events[0]
	if ev.Type != "domain.verified" || ev.Domain != "verified.example.test" || !strings.HasPrefix(ev.ID, "evt_") {
		t.Errorf("domain.verified event = %+v", ev)
	}
	if ev.Timestamp != base.Format(time.RFC3339) {
		t.Errorf("timestamp = %q, want %q", ev.Timestamp, base.Format(time.RFC3339))
	}
	for _, banned := range []string{"recipientDomain", "smtpCode", "enrollment", "source"} {
		if strings.Contains(body, banned) {
			t.Errorf("domain.verified body leaked %q: %s", banned, body)
		}
	}

	all, body := get("")
	if len(all.Events) != 2 {
		t.Fatalf("unfiltered returned %d events, want 2 (delivered + verified) (body=%s)", len(all.Events), body)
	}
	if all.Events[0].Type != "domain.verified" || all.Events[1].Type != "message.delivered" {
		t.Errorf("unfiltered types = [%q %q], want [domain.verified message.delivered]", all.Events[0].Type, all.Events[1].Type)
	}
}
