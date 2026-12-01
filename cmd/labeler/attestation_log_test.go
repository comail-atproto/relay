// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

func TestDroppedAttestationLogsRedactMemberInput(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaapfqquuov"
	for _, tc := range []struct {
		name, identity, domain, selector, private string
		revoked                                   bool
	}{
		{"invalid DID", "private-member@example.test", "example.test", "default", "private-member@example.test", false},
		{"invalid domain", did, "private-domain@example.test", "default", "private-domain@example.test", false},
		{"invalid selector", did, "example.test", "private-selector@example.test", "private-selector@example.test", false},
		{"revoked DID", did, "example.test", "default", did, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.New(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if tc.revoked {
				if err := st.MarkRevoked(t.Context(), tc.identity, "operator_delete"); err != nil {
					t.Fatal(err)
				}
			}
			var output bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&output)
			t.Cleanup(func() { log.SetOutput(previous) })
			att := jetstream.ReceivedAttestation{
				DID: tc.identity, Domain: tc.domain, RKey: "record",
				DKIMSelectors: []string{tc.selector}, Operation: "create",
			}
			if err := handleAttestation(t.Context(), st, nil, att); err != nil {
				t.Fatalf("drop returned an error: %v", err)
			}
			got := output.String()
			if strings.Contains(got, tc.identity) || strings.Contains(got, tc.private) {
				t.Fatal("drop log contains raw member input")
			}
			if !strings.Contains(got, loghash.ForLog(tc.identity)) {
				t.Fatal("drop log lacks a hashed identity for correlation")
			}
		})
	}
}
