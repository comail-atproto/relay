// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type accountMarqueFixture struct{ did, domain, pds string }

func (f *accountMarqueFixture) Detect(_ context.Context, did, pds, domain string) (bool, error) {
	f.did, f.pds, f.domain = did, pds, domain
	return true, nil
}
func (*accountMarqueFixture) DetectDNSPublished(context.Context, string, string, string, string) (bool, error) {
	return false, nil
}
func (f *accountMarqueFixture) ListUserDomains(_ context.Context, did, pds string) ([]string, error) {
	f.did, f.pds = did, pds
	return []string{" New.Example ", "new.example", "owned.example", ""}, nil
}

func TestBuildersMarqueReadsBindPDSLookupToSignedMember(t *testing.T) {
	api, store := testAccountAPI(t)
	const did = "did:plc:marque-reader"
	seedAliasMember(t, store, did, "owned.example")
	fixture := &accountMarqueFixture{}
	api.SetConsoleDomainDependencies(ConsoleDomainDependencies{MarqueDetector: fixture, MarquePurchaseLister: fixture})
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("marque-read-test-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue(did, "new.example", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, subject, action, body, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/builders/v1/admin/account/member/"+subject+"/"+action, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", token)
		request.Header.Set("User-Agent", "browser")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	purchases := call("GET", did, "marque-purchases", "", proof)
	if purchases.Code != 200 {
		t.Fatalf("purchases=%d %s", purchases.Code, purchases.Body.String())
	}
	var result struct{ Purchases []struct{ Domain string } }
	if err := json.Unmarshal(purchases.Body.Bytes(), &result); err != nil || len(result.Purchases) != 1 || result.Purchases[0].Domain != "new.example" {
		t.Fatalf("picker result=%+v error=%v", result, err)
	}
	probe := call("POST", did, "marque-probe", `{"domain":" New.Example "}`, proof)
	var detected struct{ Detected, HandleMatchesDomain bool }
	if err := json.Unmarshal(probe.Body.Bytes(), &detected); err != nil || probe.Code != 200 || !detected.Detected || !detected.HandleMatchesDomain {
		t.Fatalf("probe=%d %s", probe.Code, probe.Body.String())
	}
	if fixture.did != did || fixture.domain != "new.example" || fixture.pds != "" {
		t.Fatalf("caller controlled PDS lookup: %+v", fixture)
	}
	for _, tc := range []struct {
		method, subject, action, body, token string
		want                                 int
	}{
		{"GET", "did:plc:other", "marque-purchases", "", proof, 403},
		{"GET", did, "marque-purchases", "", "", 401},
		{"GET", did, "marque-probe", "", proof, 403},
		{"POST", did, "marque-probe", `{"domain":"127.0.0.1"}`, proof, 400},
	} {
		if got := call(tc.method, tc.subject, tc.action, tc.body, tc.token); got.Code != tc.want {
			t.Errorf("%s %s=%d want %d", tc.method, tc.action, got.Code, tc.want)
		}
	}
}

type unavailableMarqueLister struct{}

func (unavailableMarqueLister) ListUserDomains(ctx context.Context, _, _ string) ([]string, error) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 3*time.Second {
		return nil, errors.New("missing bounded lookup")
	}
	return nil, errors.New("PDS unavailable")
}

type unavailableMarqueStore struct{}

func (unavailableMarqueStore) ListMemberDomains(context.Context, string) ([]relaystore.MemberDomain, error) {
	return nil, errors.New("store unavailable")
}

func TestMarqueReadFailuresPreserveManualEnrollment(t *testing.T) {
	for _, reader := range []MemberMarqueReader{{}, {PurchaseLister: unavailableMarqueLister{}}} {
		response := httptest.NewRecorder()
		reader.ServePurchases(response, httptest.NewRequest("GET", "/", nil), "did:plc:member")
		if response.Code != 200 || !strings.Contains(response.Body.String(), `"purchases":[]`) {
			t.Fatalf("optional picker failed closed: %d %s", response.Code, response.Body.String())
		}
	}
	reader := MemberMarqueReader{Store: unavailableMarqueStore{}, PurchaseLister: &accountMarqueFixture{}}
	response := httptest.NewRecorder()
	reader.ServePurchases(response, httptest.NewRequest("GET", "/", nil), "did:plc:member")
	var result MarquePurchasesResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != 200 || len(result.Purchases) != 2 {
		t.Fatalf("failed local filter discarded PDS domains: %d %s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest("POST", "/", strings.NewReader("domain=example.test"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	reader.ServeProbe(response, request, "did:plc:member", "")
	if response.Code != 503 {
		t.Fatalf("missing detector pretended registration was absent: %d", response.Code)
	}
}
