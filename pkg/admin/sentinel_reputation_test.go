// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/trustsignal"
)

type testTrustProvider struct {
	signal *trustsignal.Signal
	err    error
	calls  int
}

func (p *testTrustProvider) GetTrustSignal(context.Context, string) (*trustsignal.Signal, error) {
	p.calls++
	return p.signal, p.err
}

func TestSenderReputationTrustContractAndAuth(t *testing.T) {
	api, _ := newSenderReputationAPI(t)
	provider := &testTrustProvider{signal: &trustsignal.Signal{Version: 1, Tier: "orange", Confidence: 0.5, AnomalyCount: 2, EvaluatedAt: time.Now().UTC()}}
	api.SetTrustSignalProvider(provider)
	srv := httptest.NewServer(api)
	defer srv.Close()
	client := label.NewHTTPReputationClient(srv.URL, "wrong", srv.Client())
	if _, err := client.SenderReputation(context.Background(), "did:plc:abcdefghijklmnopqrstuvwx", time.Now().Add(-time.Hour)); err == nil || provider.calls != 0 {
		t.Fatal("unauthenticated call reached trust provider")
	}
	client = label.NewHTTPReputationClient(srv.URL, "test-admin-token", srv.Client())
	rep, err := client.SenderReputation(context.Background(), "did:plc:abcdefghijklmnopqrstuvwx", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sentinel == nil || rep.Sentinel.Effect(time.Now()) != "hard_negative" || rep.Sentinel.AnomalyCount != 2 {
		t.Fatalf("contract lost: %+v", rep)
	}
	provider.err = errors.New("unavailable")
	rep, err = client.SenderReputation(context.Background(), "did:plc:abcdefghijklmnopqrstuvwx", time.Now().Add(-time.Hour))
	if err != nil || rep.Sentinel != nil {
		t.Fatalf("provider failure: %v %v", rep, err)
	}
	// The public/session API has no new unauthenticated signal route.
	req := httptest.NewRequest(http.MethodGet, "/sender-reputation", nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatal("private signal exposed publicly")
	}
}
