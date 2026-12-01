// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestDashboardTestSendMissingLabelsReturnsForbidden(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const did = "did:plc:dashboardlabels"
	const domain = "labels.example"
	if err := relaystoretest.EnrollMember(t.Context(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
	}, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
	}); err != nil {
		t.Fatal(err)
	}
	sender := relay.NewWarmupSender(relay.WarmupConfig{
		MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
			return &relay.MemberWithDomains{
				DID: did, Status: relaystore.StatusActive,
				Domains: []relay.DomainInfo{{Domain: domain}},
			}, nil
		},
		SafetyPolicyCheck: authoritativeMemberSafetyPolicyCheck(store, nil, memberSafetyPolicyDeps{
			labels: relay.NewLabelChecker("http://labeler.invalid", emptyLabelsClient()),
		}),
		InsertMessage: func(context.Context, string, string, string, string) (int64, error) {
			t.Fatal("missing labels must prevent message insertion")
			return 0, nil
		},
	})
	api := admin.New(store, "test-token", "relay.example")
	api.SetWarmupSender(sender)
	req := httptest.NewRequest(http.MethodPost, "/admin/account/member/"+did+"/test-send",
		strings.NewReader(`{"domain":"labels.example","recipient":"owner@example.test"}`))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"error":"test_send_verification_pending"`) {
		t.Fatalf("body = %q, want verification-pending error", rec.Body.String())
	}
	rows, err := store.ListSendTestResults(t.Context(), domain, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("recorded %d sends for an unauthorized request", len(rows))
	}
}
