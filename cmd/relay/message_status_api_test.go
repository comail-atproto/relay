// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestMessageStatusAPI(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mux := buildInfraMux(nil, rig.h, http.NotFoundHandler(), nil)
	sent := sendWithKey(rig, rig.apiKey, validBody(rig))
	var accepted sendResponse
	if err := json.Unmarshal(sent.Body.Bytes(), &accepted); err != nil || sent.Code != 200 || len(accepted.Accepted) != 1 {
		t.Fatalf("send: %d %s", sent.Code, sent.Body.String())
	}
	id := accepted.Accepted[0].MessageID
	lookup := func(method, key string, id int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, fmt.Sprintf("/v1/messages/%d", id), nil)
		req.Header.Set("X-Atmos-DID", rig.did)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		state, code string
		smtpCode    int
	}{
		{relaystore.MsgQueued, "", 0},
		{relaystore.MsgDeferred, "DELIVERY_DEFERRED", 451},
		{relaystore.MsgBounced, "DELIVERY_REJECTED", 550},
		{relaystore.MsgFailed, "DELIVERY_FAILED", 0},
		{relaystore.MsgDeliveryUnknown, "DELIVERY_UNKNOWN", 0},
		{relaystore.MsgSent, "", 250},
	} {
		t.Run(tc.state, func(t *testing.T) {
			if tc.state != relaystore.MsgQueued {
				if err := rig.store.UpdateMessageStatus(t.Context(), id, tc.state, tc.smtpCode); err != nil {
					t.Fatal(err)
				}
			}
			rec := lookup(http.MethodGet, rig.apiKey, id)
			var result struct {
				MessageID   int64     `json:"messageId"`
				Status      string    `json:"status"`
				CreatedAt   time.Time `json:"createdAt"`
				DeliveredAt time.Time `json:"deliveredAt"`
				SMTPCode    int       `json:"smtpCode"`
				ErrorCode   string    `json:"errorCode"`
			}
			err := json.Unmarshal(rec.Body.Bytes(), &result)
			if err != nil || rec.Code != 200 || result.MessageID != id || result.Status != tc.state ||
				result.CreatedAt.IsZero() || result.DeliveredAt.IsZero() == (tc.state == relaystore.MsgSent) ||
				result.ErrorCode != tc.code || result.SMTPCode != tc.smtpCode {
				t.Fatalf("lookup: %d %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "@") {
				t.Fatalf("unsafe response: %s %s", rec.Header(), rec.Body.String())
			}
		})
	}

	const otherDID = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	if err := relaystoretest.InsertMember(t.Context(), rig.store, &relaystore.Member{DID: otherDID, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	addOwnedDomain(t, rig, "other.example.test", "atmos20260202")
	const accountKey = "message-status-account-key"
	seedAPIKey(t, rig, "Account key", "", accountKey)
	for _, tc := range []struct {
		did, domain    string
		accountCanRead bool
	}{
		{otherDID, rig.domain, false},
		{rig.did, "other.example.test", true},
		{rig.did, "removed.example.test", false},
	} {
		otherID, err := rig.store.InsertMessage(t.Context(), &relaystore.Message{
			MemberDID: tc.did, FromAddr: "private@" + tc.domain, ToAddr: "pii@private.test",
			Status: relaystore.MsgQueued, CreatedAt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{rig.apiKey, accountKey} {
			rec := lookup(http.MethodGet, key, otherID)
			if key == accountKey && tc.accountCanRead {
				if rec.Code != 200 {
					t.Fatalf("account key lookup: %d %s", rec.Code, rec.Body.String())
				}
				continue
			}
			missing := lookup(http.MethodGet, key, 99999999)
			if rec.Code != 404 || missing.Code != 404 || rec.Body.String() != missing.Body.String() ||
				decodeError(rec.Body.Bytes()).Code != "MESSAGE_NOT_FOUND" {
				t.Fatalf("lookup mismatch: %d %s, missing: %d %s", rec.Code, rec.Body.String(), missing.Code, missing.Body.String())
			}
		}
	}
	for _, tc := range []struct {
		method, key string
		status      int
	}{
		{http.MethodGet, "", 401},
		{http.MethodGet, "wrong-key", 401},
		{http.MethodPost, rig.apiKey, 405},
	} {
		if rec := lookup(tc.method, tc.key, id); rec.Code != tc.status {
			t.Errorf("%s lookup: %d %s, want %d", tc.method, rec.Code, rec.Body.String(), tc.status)
		}
	}
}
