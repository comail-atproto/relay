// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

func TestPDSHostClaimMessage(t *testing.T) {
	target := pdsTarget{ProviderID: "provider", RepoDID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}
	claim := pdsClaim{OperationID: "op", RequestDigest: "digest", Attempt: 1, ClaimToken: "token", Recipients: []string{"bob@example.test"}}
	sum := sha256.Sum256([]byte(claim.ClaimToken))
	state := pdsState{
		SubmissionID: "submission", OperationID: claim.OperationID, RequestDigest: claim.RequestDigest, Attempt: claim.Attempt,
		Intent:    pdsIntent{OperationID: claim.OperationID, LogicalMessageID: "logical", Fingerprint: "fingerprint"},
		Decisions: []pdsDecision{{Attempt: claim.Attempt, Decision: "send", ClaimTokenSHA256: "sha256-" + hex.EncodeToString(sum[:]), ClaimedAt: "2026-11-10T12:00:00Z", Recipients: claim.Recipients}},
	}
	const snapshot = "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		mode     string
		header   string
		snapshot string
		want     string
	}{
		{"combined", "1", "", "synthetic"},
		{"legacy", "1", "", "synthetic"},
		{"null message", "1", "", "synthetic"},
		{"accounting", "revalidate", "", "synthetic"},
		{"unchanged", "revalidate", snapshot, "synthetic"},
		{"changed", "revalidate", snapshot, "fresh"},
		{"moved", "revalidate", snapshot, ""},
		{"wrong snapshot", "revalidate", snapshot, ""},
		{"wrong confirmation", "revalidate", snapshot, ""},
		{"missing confirmation", "revalidate", snapshot, ""},
		{"wrong attempt", "1", "", ""},
		{"wrong target", "1", "", ""},
		{"empty message", "1", "", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var reads atomic.Int32
			mode := tc.mode
			request := claim
			request.readAfterPreparation = tc.header == "revalidate"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				message := map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "submissionId": "submission",
					"operationId": "op", "attempt": 1, "logicalMessageId": "logical", "fingerprint": "fingerprint", "raw": []byte("synthetic")}
				if r.URL.Path == "/v3/submissions/message" {
					reads.Add(1)
					if tc.snapshot != "" {
						delete(message, "raw")
						message["snapshotId"] = snapshot
						switch mode {
						case "changed":
							delete(message, "snapshotId")
							message["raw"] = []byte("fresh")
						case "moved":
							w.WriteHeader(http.StatusConflict)
							return
						case "wrong snapshot":
							message["snapshotId"] = snapshot[:len(snapshot)-1] + "0"
						case "wrong confirmation":
							message["attempt"] = 2
						case "missing confirmation":
							delete(message, "snapshotId")
						}
					}
					if got := r.Header.Get("X-Comail-Claim-Snapshot"); got != tc.snapshot {
						t.Errorf("unexpected snapshot header %q", got)
					}
					json.NewEncoder(w).Encode(message)
					return
				}
				if r.URL.Path != "/v3/submissions/claim" || r.Header.Get("X-Comail-Claim-Message") != tc.header {
					t.Errorf("unexpected claim path or header, want X-Comail-Claim-Message %q", tc.header)
				}
				response := map[string]any{"version": 3, "providerId": target.ProviderID, "target": target, "claimToken": claim.ClaimToken, "result": state}
				if tc.snapshot != "" {
					message["snapshotId"] = snapshot
				}
				if mode != "legacy" && mode != "accounting" {
					response["message"] = message
				}
				switch mode {
				case "null message":
					response["message"] = nil
				case "wrong attempt":
					message["attempt"] = 2
				case "wrong target":
					message["target"] = pdsTarget{ProviderID: "different"}
				case "empty message":
					message["raw"] = []byte{}
				}
				json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			host, err := newPDSHost(server.URL, "synthetic-relay-token", server.Client())
			if err != nil {
				t.Fatal(err)
			}
			got, err := host.claim(t.Context(), target, request)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := host.message(t.Context(), target, request, got)
			if tc.want != "" {
				if err != nil || string(raw) != tc.want {
					t.Fatalf("got %q, %v; want %q", raw, err, tc.want)
				}
			} else if err == nil || raw != nil {
				t.Fatalf("expected no message, got %q, %v", raw, err)
			}
			var expected int32
			if mode == "legacy" || mode == "null message" || request.readAfterPreparation {
				expected = 1
			}
			if reads.Load() != expected {
				t.Fatalf("separate message reads: %d", reads.Load())
			}
		})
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
