// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersConsolePolicyUsesOwnedRowsAndAuthoritativeSafety(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:console-owner"
	now := time.Now().UTC()
	member := &relaystore.Member{DID: did, Status: relaystore.StatusSuspended, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now.Add(-30 * 24 * time.Hour)}
	if err := relaystoretest.InsertMember(context.Background(), store, member); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMemberDomain(context.Background(), store, &relaystore.MemberDomain{DID: did, Domain: "owner.test", APIKeyHash: []byte("private-hash"), DKIMRSAPriv: []byte{}, DKIMEdPriv: []byte{}, CreatedAt: now.Add(-24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/builders/v1/admin/account/member/" + did + "/console-policy", 200},
		{"GET", "/builders/v1/admin/account/member/did:plc:foreign/console-policy", 403},
		{"POST", "/builders/v1/admin/account/member/" + did + "/console-policy", 403},
	} {
		request := httptest.NewRequest(tc.method, tc.path, nil)
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", proof)
		request.Header.Set("User-Agent", "browser")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("%s %s: %d want%d", tc.method, tc.path, response.Code, tc.want)
		}
		if tc.want != 200 {
			continue
		}
		var body struct {
			Safety       *MemberSafetyStatus
			LabelsKnown  bool
			CanAddDomain struct {
				Allowed        bool
				Reason, Target string
			}
			DomainWarming map[string]struct {
				Tier                          string
				Hourly, Daily, Day, TotalDays int
			}
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Safety == nil || body.Safety.SendingAllowed || body.Safety.ReasonCode != "account_suspended" {
			t.Fatalf("unsafe console decision: %+v", body)
		}
		if body.CanAddDomain.Allowed || !strings.Contains(body.CanAddDomain.Reason, "suspended") || body.CanAddDomain.Target != "/account" {
			t.Fatalf("addition decision: %+v", body.CanAddDomain)
		}
		warm, ok := body.DomainWarming["owner.test"]
		if !ok || warm.Tier != "warming" || warm.Hourly != 2 || warm.Daily != 10 || warm.TotalDays != 14 {
			t.Fatalf("domain clock not resolved by Relay: %+v", body.DomainWarming)
		}
		if body.LabelsKnown {
			t.Fatal("unwired labels reported as known")
		}
		if strings.Contains(response.Body.String(), "DKIMRSAPriv") || strings.Contains(response.Body.String(), "private-hash") {
			t.Fatal("private fields leaked")
		}
	}
}
