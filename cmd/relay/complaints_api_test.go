// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestComplaintsAPI(t *testing.T) {
	rig := newSendAPITestRig(t)
	mux := buildInfraMux(nil, rig.h, http.NotFoundHandler(), nil)
	created := time.Now().UTC()
	const foreignDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const foreignDomain = "different.example.test"
	if err := relaystoretest.InsertMember(t.Context(), rig.store, &relaystore.Member{DID: foreignDID, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	addOwnedDomain(t, &sendAPITestRig{store: rig.store, did: foreignDID}, foreignDomain, "atmos20260201")
	addOwnedDomain(t, rig, "another.example.test", "atmos20260202")
	const allDomains = "complaint-test-account-key"
	seedAPIKey(t, rig, "Account key", "", allDomains)
	send := func(did, domain, messageID string, copies int) int64 {
		t.Helper()
		var id int64
		for i := range copies {
			var err error
			id, err = rig.store.InsertMessage(t.Context(), &relaystore.Message{
				MemberDID: did, FromAddr: "sender@" + domain, ToAddr: "person" + strconv.Itoa(i) + "@private.test",
				MessageID: messageID, Status: relaystore.MsgSent, CreatedAt: created,
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	complain := func(did, domain, messageID, provider string) {
		t.Helper()
		if claimed, _, _, err := rig.store.ProcessFBLReport(t.Context(), did, domain, messageID, "", "", "abuse", provider); err != nil || !claimed {
			t.Fatalf("report = %v, %v, want claimed", claimed, err)
		}
	}
	firstID := send(rig.did, rig.domain, "<private-id@host.test>", 1)
	complain(rig.did, rig.domain, "<private-id@host.test>", "Yahoo")
	send(rig.did, rig.domain, "<fan-out@host.test>", 2)
	complain(rig.did, rig.domain, "<fan-out@host.test>", "raw RFC report person@private.test")
	send(foreignDID, rig.domain, "<private-id@host.test>", 1)
	complain(foreignDID, rig.domain, "<private-id@host.test>", "Google")
	send(rig.did, "another.example.test", "<other-domain@host.test>", 1)
	complain(rig.did, "another.example.test", "<other-domain@host.test>", "Microsoft")
	send(rig.did, rig.domain, "<legacy@host.test>", 1)
	if _, err := rig.store.InsertFeedbackEvent(t.Context(), &relaystore.FeedbackEvent{
		MemberDID: rig.did, EventType: "complaint", MessageID: "<legacy@host.test>", CreatedAt: created,
	}); err != nil {
		t.Fatal(err)
	}
	send(rig.did, rig.domain, "<old@host.test>", 1)
	complain(rig.did, rig.domain, "<old@host.test>", "Yahoo")
	if _, err := rig.store.SQLDB().ExecContext(t.Context(), "UPDATE feedback_events SET created_at = ? WHERE message_id = ?",
		created.Add(-31*24*time.Hour).Format(time.RFC3339Nano), "<old@host.test>"); err != nil {
		t.Fatal(err)
	}
	send(rig.did, rig.domain, "<ambiguous@host.test>", 1)
	send(rig.did, "another.example.test", "<ambiguous@host.test>", 1)
	complain(rig.did, rig.domain, "<ambiguous@host.test>", "Yahoo")

	get := func(key, domain, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/complaints?domain="+domain+"&"+query, nil)
		req.Header.Set("X-Atmos-DID", rig.did)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	type page struct {
		Events []struct {
			Domain, Provider string
			Timestamp        time.Time
			MessageID        int64
		}
		NextCursor *int64
	}
	first := get(rig.apiKey, rig.domain, "limit=1")
	var a page
	if err := json.Unmarshal(first.Body.Bytes(), &a); err != nil || first.Code != 200 ||
		len(a.Events) != 1 || a.Events[0].Provider != "other" || a.Events[0].MessageID != 0 ||
		a.Events[0].Timestamp.IsZero() || a.NextCursor == nil {
		t.Fatalf("first page: %d %s", first.Code, first.Body.String())
	}
	second := get(rig.apiKey, rig.domain, "limit=1&cursor="+strconv.FormatInt(*a.NextCursor, 10))
	var b page
	if err := json.Unmarshal(second.Body.Bytes(), &b); err != nil || second.Code != 200 ||
		len(b.Events) != 1 || b.Events[0].Domain != rig.domain || b.Events[0].Provider != "yahoo" ||
		b.Events[0].MessageID != firstID || b.NextCursor != nil {
		t.Fatalf("second page: %d %s", second.Code, second.Body.String())
	}
	for _, rec := range []*httptest.ResponseRecorder{first, second} {
		if rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "@") ||
			strings.Contains(rec.Body.String(), "raw RFC report") {
			t.Fatalf("private complaint fields escaped: %s", rec.Body.String())
		}
	}
	missing := get(rig.apiKey, "missing.example.test", "")
	for _, rec := range []*httptest.ResponseRecorder{
		get(rig.apiKey, "another.example.test", ""), get(allDomains, foreignDomain, ""),
	} {
		if rec.Code != 404 || rec.Body.String() != missing.Body.String() {
			t.Fatalf("domain lookup: %d %s, missing: %d %s", rec.Code, rec.Body.String(), missing.Code, missing.Body.String())
		}
	}
	if rec := get(allDomains, "another.example.test", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "microsoft") {
		t.Fatalf("account key could not read owned domain: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		key, domain, query string
		status             int
	}{
		{"", rig.domain, "", 401},
		{rig.apiKey, "", "", 400},
		{rig.apiKey, rig.domain, "limit=0", 400},
		{rig.apiKey, rig.domain, "cursor=invalid", 400},
	} {
		if rec := get(tc.key, tc.domain, tc.query); rec.Code != tc.status {
			t.Errorf("lookup: %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
		}
	}
}
