// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPDSHostResolvesOnlyTheRequestedActor(t *testing.T) {
	actor := "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/submissions/resolve" || r.Header.Get("Authorization") != "Bearer synthetic-relay-token" {
			t.Error("wrong route or credential")
		}
		var req struct {
			Version  int    `json:"version"`
			ActorDID string `json:"actorDid"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Version != 3 || req.ActorDID != actor {
			t.Error("wrong actor request")
		}
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "supported": true, "target": map[string]string{"repoDid": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "providerId": "provider", "origin": "https://pds.example", "spaceUri": "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/space/email.atmos.mailbox/primary", "epoch": "1"}})
	}))
	defer server.Close()
	host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.resolve(t.Context(), actor); err == nil {
		t.Fatal("accepted another actor's target")
	}
}

func TestPDSHostRejectsClaimTokenMismatch(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Origin: "https://pds.example", SpaceURI: "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/space/email.atmos.mailbox/primary", Epoch: "1"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/submissions/claim" {
			t.Error("wrong path")
		}
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "claimToken": "different", "result": map[string]any{"operationId": "op", "requestDigest": "digest", "attempt": 1}})
	}))
	defer server.Close()
	host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = host.claim(t.Context(), target, pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, ClaimToken: "expected", Recipients: []string{"bob@example.test"}})
	if err == nil {
		t.Fatal("accepted a different claim token")
	}
}

func TestPDSHostAcceptsOnlyMatchingUnfinishedDecision(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, ClaimToken: "token", Recipients: []string{"bob@example.test"}}
	sum := sha256.Sum256([]byte(claim.ClaimToken))
	state := pdsState{SubmissionID: "submission", OperationID: claim.OperationID, RequestDigest: claim.RequestDigest, Attempt: claim.Attempt, Intent: pdsIntent{OperationID: claim.OperationID}, Decisions: []pdsDecision{{Attempt: claim.Attempt, Decision: "send", ClaimTokenSHA256: "sha256-" + hex.EncodeToString(sum[:]), ClaimedAt: "2026-11-10T12:00:00Z", Recipients: claim.Recipients}}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "claimToken": claim.ClaimToken, "result": state})
	}))
	defer server.Close()
	host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.claim(t.Context(), target, claim); err != nil {
		t.Fatal(err)
	}
	state.Decisions[0].Result = []pdsOutcome{{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250}}
	if _, err := host.claim(t.Context(), target, claim); err == nil {
		t.Fatal("accepted a decision with an existing result")
	}
}

func TestPDSHostRejectsMessageForAnotherAttempt(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, ClaimToken: "token"}
	state := pdsState{SubmissionID: "submission", Intent: pdsIntent{OperationID: "op", LogicalMessageID: "logical", Fingerprint: "fingerprint"}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "submissionId": "submission", "operationId": "op", "attempt": 2, "logicalMessageId": "logical", "fingerprint": "fingerprint", "raw": []byte("message")})
	}))
	defer server.Close()
	host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.message(t.Context(), target, claim, state); err == nil {
		t.Fatal("accepted message for another attempt")
	}
}

func TestPDSHostRejectsUnverifiedResult(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, ClaimToken: "token", Recipients: []string{"bob@example.test"}}
	outcomes := []pdsOutcome{{Recipient: "bob@example.test", Status: "accepted", SMTPCode: 250}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "result": pdsState{SubmissionID: "submission", OperationID: "op", RequestDigest: "digest", Attempt: 1}})
	}))
	defer server.Close()
	host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if err := host.recordResult(t.Context(), target, claim, outcomes); err == nil {
		t.Fatal("accepted result without verified decision")
	}
}

func TestPDSHostUsesAuthorityEndpoint(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Origin: "https://pds.example", SpaceURI: "primary", Epoch: "1"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authority/v3/submissions/resolve" || r.Header.Get("Authorization") != "Bearer synthetic-relay-token" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"version": 3, "supported": true, "target": target})
	}))
	defer server.Close()
	for _, path := range []string{"/authority", "/authority/"} {
		host, err := newPDSHost(server.URL+path, "synthetic-relay-token", server.Client())
		if err != nil {
			t.Fatal(err)
		}
		got, err := host.resolve(t.Context(), target.RepoDID)
		if err != nil || got != target {
			t.Fatalf("resolve through %s: got %+v, err %v", path, got, err)
		}
	}
	for _, path := range []string{"/other", "/authority//", "/%61uthority", "/authority?unused=1", "/authority?", "/authority#"} {
		if _, err := newPDSHost(server.URL+path, "synthetic-relay-token", server.Client()); err == nil {
			t.Errorf("accepted invalid endpoint %q", path)
		}
	}
}
