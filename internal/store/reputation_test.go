// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestReputationSubjectsPaginationIncludesOrphanedLabels(t *testing.T) {
	st, err := New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	for _, att := range []Attestation{{DID: "did:plc:a", Domain: "a.example"}, {DID: "did:plc:a", Domain: "b.example"}, {DID: "did:plc:c", Domain: "c.example"}} {
		att.CreatedAt = time.Now()
		if err := st.UpsertAttestation(ctx, &att); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.InsertLabel(ctx, &Label{Src: "did:plc:issuer", URI: "did:plc:b", Val: "clean-sender", Cts: time.Now().Format(time.RFC3339), Sig: []byte{1}, RawCBOR: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	first, err := st.ReputationSubjects(ctx, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, []string{"did:plc:a", "did:plc:b"}) {
		t.Fatalf("first=%v", first)
	}
	second, err := st.ReputationSubjects(ctx, first[1], 2)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(second, []string{"did:plc:c"}) {
		t.Fatalf("second=%v", second)
	}
}
