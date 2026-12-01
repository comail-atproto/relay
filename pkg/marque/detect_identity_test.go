// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const detectionRecordCID = "bafyreie5ncv4iv6lazzh62u5dx6rv27istp4jb6sub7j5mfvmuqcyjkiui"

func TestDetectMarqueDomain_RecordIdentity(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const uri = "at://" + did + "/at.marque.domain/domain.example.com"
	for _, tt := range []struct {
		name, uri, cid, recordType string
		wantDetected               bool
	}{
		{"matching record", uri, detectionRecordCID, "at.marque.domain", true},
		{"missing URI", "", detectionRecordCID, "at.marque.domain", false},
		{"different repository", "at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/at.marque.domain/domain.example.com", detectionRecordCID, "at.marque.domain", false},
		{"different collection", "at://" + did + "/at.marque.dns/domain.example.com", detectionRecordCID, "at.marque.domain", false},
		{"different record key", "at://" + did + "/at.marque.domain/other.example.com", detectionRecordCID, "at.marque.domain", false},
		{"missing CID", uri, "", "at.marque.domain", false},
		{"malformed CID", uri, "not-a-cid", "at.marque.domain", false},
		{"missing type", uri, detectionRecordCID, "", false},
		{"different type", uri, detectionRecordCID, "at.marque.dns", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/xrpc/com.atproto.repo.getRecord" || r.URL.Query().Get("repo") != did ||
					r.URL.Query().Get("collection") != "at.marque.domain" || r.URL.Query().Get("rkey") != "domain.example.com" {
					t.Errorf("unexpected record lookup: %s", r.URL)
					http.NotFound(w, r)
					return
				}
				value := map[string]any{"domain": "domain.example.com"}
				if tt.recordType != "" {
					value["$type"] = tt.recordType
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"uri": tt.uri, "cid": tt.cid, "value": value})
			}))
			t.Cleanup(pds.Close)
			client := NewClient(pds.Client(), "", DefaultTimeout)
			result, err := client.DetectMarqueDomain(context.Background(), did, pds.URL, "domain.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if result.Detected != tt.wantDetected || (result.Record != nil) != tt.wantDetected {
				t.Fatalf("result = %+v, want detected and record present = %t", result, tt.wantDetected)
			}
			if result.PDSHost != pds.URL {
				t.Fatalf("PDSHost = %q, want %q", result.PDSHost, pds.URL)
			}
		})
	}
}
