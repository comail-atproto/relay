// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The advisory check does not debit. Final acceptance debits each
// deliverable recipient, and an over-budget batch must queue no messages.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestSendAPI_MultiRecipient_DebitsPerRecipient(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	body := `{"from":"alice@` + rig.domain + `","to":["bob@a.test","carol@b.test","dave@c.test"],"subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	var resp sendResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response not JSON: %v", err)
	}
	if len(resp.Accepted) != 3 {
		t.Fatalf("accepted = %d, want 3; body=%q", len(resp.Accepted), rec.Body.String())
	}

	hourlyWindow := time.Now().UTC().Truncate(time.Hour)
	hourly, err := rig.store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow)
	if err != nil {
		t.Fatalf("GetRateCount hourly: %v", err)
	}
	if hourly != 3 {
		t.Errorf("hourly counter = %d, want 3 — multi-recipient batch must debit one unit per recipient (chainlink #601)", hourly)
	}

	dailyWindow := time.Date(
		time.Now().UTC().Year(), time.Now().UTC().Month(), time.Now().UTC().Day(),
		0, 0, 0, 0, time.UTC,
	)
	daily, err := rig.store.GetRateCount(t.Context(), rig.did, relaystore.WindowDaily, dailyWindow)
	if err != nil {
		t.Fatalf("GetRateCount daily: %v", err)
	}
	if daily != 3 {
		t.Errorf("daily counter = %d, want 3 — multi-recipient batch must debit one unit per recipient (chainlink #601)", daily)
	}
}

func TestSendAPI_MultiRecipient_RateLimit_RejectsWholeBatchOverBudget(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	const seededHourlyLimit = 100
	const preFill = seededHourlyLimit - 2
	hourlyWindow := time.Now().UTC().Truncate(time.Hour)
	if _, err := rig.store.CheckAndIncrementRate(
		t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow,
		preFill, seededHourlyLimit,
	); err != nil {
		t.Fatalf("seed hourly counter to %d: %v", preFill, err)
	}

	body := `{"from":"alice@` + rig.domain + `","to":["bob@a.test","carol@b.test","dave@c.test"],"subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 — over-budget multi-recipient batch must be rejected wholesale (chainlink #601); body=%q",
			rec.Code, rec.Body.String())
	}
	got := decodeError(rec.Body.Bytes())
	if got.Code != "RATE_LIMITED" {
		t.Errorf("code = %q, want RATE_LIMITED", got.Code)
	}

	hourly, err := rig.store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow)
	if err != nil {
		t.Fatalf("GetRateCount hourly: %v", err)
	}
	if hourly != preFill {
		t.Errorf("hourly counter = %d after over-budget rejection, want %d (atomic rollback contract)", hourly, preFill)
	}

	total, _, err := rig.store.GetMessageCounts(t.Context(), rig.did, time.Time{})
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if total != 0 {
		t.Errorf("messages count = %d, want 0 — rate-limit rejection must not enqueue any recipient", total)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0 — rate-limit rejection must not enqueue any recipient", depth)
	}
}

func TestSendAPI_MultiRecipient_RateLimit_AcceptsBatchAtExactBudget(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	const seededHourlyLimit = 100
	const preFill = seededHourlyLimit - 3
	hourlyWindow := time.Now().UTC().Truncate(time.Hour)
	if _, err := rig.store.CheckAndIncrementRate(
		t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow,
		preFill, seededHourlyLimit,
	); err != nil {
		t.Fatalf("seed hourly counter to %d: %v", preFill, err)
	}

	body := `{"from":"alice@` + rig.domain + `","to":["bob@a.test","carol@b.test","dave@c.test"],"subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 — batch fitting exactly in budget must succeed; body=%q",
			rec.Code, rec.Body.String())
	}
	hourly, err := rig.store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow)
	if err != nil {
		t.Fatalf("GetRateCount hourly: %v", err)
	}
	if hourly != seededHourlyLimit {
		t.Errorf("hourly counter = %d, want %d — at-budget batch must debit exactly to the cap", hourly, seededHourlyLimit)
	}
}
