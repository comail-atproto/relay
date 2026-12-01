// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"errors"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"net/http/httptest"
	"strings"
	"testing"
)

type reportingTestService struct {
	calls int
	did   string
	err   error
}

func (s *reportingTestService) GetBounceReporting(_ context.Context, did string) (*relaystore.BounceReportingStatus, error) {
	s.calls++
	s.did = did
	return &relaystore.BounceReportingStatus{Destinations: []relaystore.BounceReportingDestination{}}, s.err
}
func (s *reportingTestService) SetBounceReporting(ctx context.Context, did string, _ bool) (*relaystore.BounceReportingStatus, error) {
	return s.GetBounceReporting(ctx, did)
}

func TestBounceReportingPrivateAPI(t *testing.T) {
	api, _ := testAdminAPI(t)
	service := &reportingTestService{}
	api.SetBounceReportingService(service)
	for _, tc := range []struct {
		name, method, body, token string
		err                       error
		want                      int
	}{
		{"no bearer", "GET", "", "", nil, 401},
		{"read", "GET", "", "test-admin-token", nil, 200},
		{"head", "HEAD", "", "test-admin-token", nil, 200},
		{"write", "POST", `{"enabled":false}`, "test-admin-token", nil, 200},
		{"null boolean", "POST", `{"enabled":null}`, "test-admin-token", nil, 400},
		{"wrong type", "POST", `{"enabled":"true"}`, "test-admin-token", nil, 400},
		{"oversized body", "POST", `{"enabled":true}` + strings.Repeat(" ", 1024), "test-admin-token", nil, 400},
		{"unknown field", "POST", `{"enabled":true,"did":"did:plc:other"}`, "test-admin-token", nil, 400},
		{"missing boolean", "POST", `{}`, "test-admin-token", nil, 400},
		{"trailing body", "POST", `{"enabled":true}{}`, "test-admin-token", nil, 400},
		{"wrong method", "DELETE", "", "test-admin-token", nil, 405},
		{"operator control", "POST", `{"enabled":true}`, "test-admin-token", ErrBounceReportingRestricted, 403},
		{"no route", "POST", `{"enabled":true}`, "test-admin-token", ErrBounceReportingUnconfigured, 409},
		{"full rollout", "POST", `{"enabled":true}`, "test-admin-token", ErrBounceReportingRolloutFull, 409},
		{"rate limited", "POST", `{"enabled":true}`, "test-admin-token", ErrBounceReportingRateLimited, 429},
		{"missing member", "GET", "", "test-admin-token", relaystore.ErrMemberNotFound, 404},
		{"private failure", "GET", "", "test-admin-token", errors.New("secret database path"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service.err = tc.err
			before := service.calls
			req := httptest.NewRequest(tc.method, "/admin/bounce-reporting/did:plc:owner", strings.NewReader(tc.body))
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret database path") {
				t.Fatal("private error exposed")
			}
			if tc.want == 401 || tc.want == 400 || tc.want == 405 {
				if service.calls != before {
					t.Fatal("invalid request reached controller")
				}
			}
			if tc.want == 200 && service.did != "did:plc:owner" {
				t.Fatal("wrong reporting subject")
			}
		})
	}
}
