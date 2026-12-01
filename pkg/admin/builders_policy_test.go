// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersMemberReportsAuthoritativeDomainCapAndWarmingLimits(t *testing.T) {
	api, store := testAccountAPI(t)
	cap := 7
	member := &relaystore.Member{DID: "did:plc:policy-owner", Status: relaystore.StatusActive, HourlyLimit: 3, DailyLimit: 17, CreatedAt: time.Now().Add(-24 * time.Hour)}
	if err := relaystoretest.InsertMember(context.Background(), store, member); err != nil {
		t.Fatal(err)
	}
	if _, err := relaystoretest.SetMemberDomainCap(t.Context(), store, member.DID, &cap); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped-token", verifier)
	proof, err := issuer.Issue(member.DID, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/builders/v1/admin/account/member/"+member.DID, nil)
	request.Header.Set("Authorization", "Bearer scoped-token")
	request.Header.Set("X-Comail-Account-Session", proof)
	request.Header.Set("User-Agent", "browser")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status %d: %s", response.Code, response.Body.String())
	}
	var got struct {
		DomainCap            int
		DomainCapReason      string
		CurrentTier          string
		EffectiveHourlyLimit int
		EffectiveDailyLimit  int
		WarmingDay           int
		WarmingTotalDays     int
	}
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.DomainCap != 7 || !strings.Contains(got.DomainCapReason, "7 sending domains") {
		t.Errorf("operator domain cap not resolved by Relay: %+v", got)
	}
	if got.CurrentTier != "warming" || got.EffectiveHourlyLimit != 2 || got.EffectiveDailyLimit != 10 || got.WarmingDay < 1 || got.WarmingTotalDays != 14 {
		t.Errorf("warming-adjusted account readout missing: %+v", got)
	}
}
