// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

func newTestStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func insertSentinelTestMember(t *testing.T, s *relaystore.Store, did, domain string) {
	t.Helper()
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(context.Background(), s, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(context.Background(), s, &relaystore.MemberDomain{
		Domain: domain, DID: did,
		APIKeyHash:  []byte("hash"),
		DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"),
		DKIMSelector: "sel1", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
}

func TestSentinelAdminIndexReportsEnabled(t *testing.T) {
	s := newTestStore(t)
	engine := sentinel.New(s, sentinel.Config{Enabled: true}, nil)
	h := sentinelAdminHandler(s, engine)

	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/admin/sentinel")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	var body sentinelIndexResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !body.Enabled {
		t.Errorf("Enabled = false, want true")
	}
}

func TestSentinelAdminGetProfileNotFound(t *testing.T) {
	s := newTestStore(t)
	engine := sentinel.New(s, sentinel.Config{Enabled: true}, nil)
	h := sentinelAdminHandler(s, engine)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/admin/sentinel/did:plc:unknown-xxxxxxxxxxx")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestSentinelAdminGetProfileReturnsCurrent(t *testing.T) {
	s := newTestStore(t)
	did := "did:plc:admin-test-aaaaaaaaaaa"
	insertSentinelTestMember(t, s, did, "admin.example")
	engine := sentinel.New(s, sentinel.Config{Enabled: true}, nil)

	engine.RecordSubmission(context.Background(), did, 7, "fp-A")
	engine.RecordBounce(context.Background(), did, "user@example.com")

	h := sentinelAdminHandler(s, engine)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/admin/sentinel/" + did)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	var p sentinelProfileResponse
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.DID != did {
		t.Errorf("DID = %q, want %q", p.DID, did)
	}
	if p.WindowSends != 7 {
		t.Errorf("WindowSends = %d, want 7", p.WindowSends)
	}
	if p.WindowBounces != 1 {
		t.Errorf("WindowBounces = %d, want 1", p.WindowBounces)
	}
	if p.Tier != "green" {
		t.Errorf("Tier = %q, want green", p.Tier)
	}
}

func TestSentinelAdminRejectsNonGET(t *testing.T) {
	s := newTestStore(t)
	engine := sentinel.New(s, sentinel.Config{Enabled: true}, nil)
	h := sentinelAdminHandler(s, engine)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/admin/sentinel/x", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}
