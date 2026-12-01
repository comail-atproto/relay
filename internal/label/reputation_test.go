// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPReputationClient(t *testing.T) {
	want := &SenderReputation{
		DID:          "did:plc:test123",
		Total:        100,
		Bounces:      3,
		Complaints:   0,
		SuspendedNow: false,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("did") != "did:plc:test123" {
			http.Error(w, "missing did", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(want)
	}))
	defer srv.Close()

	client := NewHTTPReputationClient(srv.URL, "test-token", srv.Client())
	got, err := client.SenderReputation(context.Background(), "did:plc:test123", time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Total != want.Total || got.Bounces != want.Bounces || got.Complaints != want.Complaints {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestHTTPReputationClient_ErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := NewHTTPReputationClient(srv.URL, "token", srv.Client())
	_, err := client.SenderReputation(context.Background(), "did:plc:x", time.Now().Add(-30*24*time.Hour))
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

// mockReputationQuerier for manager tests
type mockReputationQuerier struct {
	rep *SenderReputation
	err error
}

func (m *mockReputationQuerier) SenderReputation(_ context.Context, _ string, _ time.Time) (*SenderReputation, error) {
	return m.rep, m.err
}

func TestComputeCleanSender(t *testing.T) {
	tests := []struct {
		name string
		rep  *SenderReputation
		err  error
		want bool
	}{
		{
			name: "clean sender — well below thresholds",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 200, Bounces: 5, Complaints: 0, SuspendedNow: false},
			want: true,
		},
		{
			name: "not enough samples",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 49, Bounces: 0, Complaints: 0, SuspendedNow: false},
			want: false,
		},
		{
			name: "exactly minimum samples, clean",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 50, Bounces: 2, Complaints: 0, SuspendedNow: false},
			want: true,
		},
		{
			name: "bounce rate exceeds 5%",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 100, Bounces: 6, Complaints: 0, SuspendedNow: false},
			want: false,
		},
		{
			name: "bounce rate exactly 5% — not clean",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 100, Bounces: 5, Complaints: 0, SuspendedNow: false},
			want: false,
		},
		{
			name: "complaint rate exceeds 0.1%",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 1000, Bounces: 0, Complaints: 2, SuspendedNow: false},
			want: false,
		},
		{
			name: "complaint rate exactly 0.1% — not clean",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 1000, Bounces: 0, Complaints: 1, SuspendedNow: false},
			want: false,
		},
		{
			name: "complaint rate just below 0.1%",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 2000, Bounces: 0, Complaints: 1, SuspendedNow: false},
			want: true,
		},
		{
			name: "suspended overrides clean stats",
			rep:  &SenderReputation{Sentinel: cleanTrustSignal(), Total: 500, Bounces: 1, Complaints: 0, SuspendedNow: true},
			want: false,
		},
		{
			name: "network error — skip (return false)",
			rep:  nil,
			err:  errors.New("connection refused"),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeCleanSender(tt.rep, tt.err)
			if got != tt.want {
				t.Errorf("computeCleanSender() = %v, want %v", got, tt.want)
			}
		})
	}
}
