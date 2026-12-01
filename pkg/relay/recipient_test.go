// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNewRecipientFromEmail(t *testing.T) {
	r := NewRecipientFromEmail("alice@example.com")
	if r.Email != "alice@example.com" {
		t.Fatalf("Email=%q, want alice@example.com", r.Email)
	}
	if r.DID != "" {
		t.Fatalf("DID=%q, want empty", r.DID)
	}
}

func TestRecipient_String(t *testing.T) {
	r := Recipient{Email: "bob@example.com", DID: "did:plc:abc"}
	if s := r.String(); s != "bob@example.com" {
		t.Fatalf("String()=%q, want bob@example.com", s)
	}
}

func TestRecipient_IsZero(t *testing.T) {
	if !(Recipient{}).IsZero() {
		t.Fatal("zero Recipient should be zero")
	}
	if NewRecipientFromEmail("x@y").IsZero() {
		t.Fatal("non-empty Recipient should not be zero")
	}
	if (Recipient{DID: "did:plc:z"}).IsZero() {
		t.Fatal("DID-only Recipient should not be zero")
	}
}

func TestRecipient_UnmarshalJSON_LegacyString(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(`"alice@example.com"`), &r); err != nil {
		t.Fatalf("unmarshal legacy string: %v", err)
	}
	if r.Email != "alice@example.com" || r.DID != "" {
		t.Fatalf("got %+v", r)
	}
}

func TestRecipient_UnmarshalJSON_Object(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(`{"email":"a@b","did":"did:plc:x"}`), &r); err != nil {
		t.Fatalf("unmarshal object: %v", err)
	}
	if r.Email != "a@b" || r.DID != "did:plc:x" {
		t.Fatalf("got %+v", r)
	}
}

func TestRecipient_UnmarshalJSON_ObjectNoDID(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(`{"email":"a@b"}`), &r); err != nil {
		t.Fatalf("unmarshal object no DID: %v", err)
	}
	if r.Email != "a@b" || r.DID != "" {
		t.Fatalf("got %+v", r)
	}
}

func TestRecipient_UnmarshalJSON_InvalidType(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(`42`), &r); err == nil {
		t.Fatal("expected error for numeric JSON")
	}
}

func TestRecipient_UnmarshalJSON_Empty(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(``), &r); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestRecipient_MarshalRoundTrip(t *testing.T) {
	orig := Recipient{Email: "a@b", DID: "did:plc:z"}
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got Recipient
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != orig {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, orig)
	}
}

func TestRecipient_MarshalJSON_Shape(t *testing.T) {
	r := NewRecipientFromEmail("x@y")
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal to map: %v", err)
	}
	if m["email"] != "x@y" {
		t.Fatalf("email=%v, want x@y", m["email"])
	}
	if _, ok := m["did"]; ok {
		t.Fatal("omitempty DID should not appear in JSON")
	}
}

// TestRecipient_StringerDoesNotLeakDID pins the load-bearing contract that
// the four delivery log lines in queue.go depend on: formatting a Recipient
// with %s must emit ONLY the email address, never the DID. If someone ever
// extends String() to include the DID, this test fails before the deploy.
func TestRecipient_StringerDoesNotLeakDID(t *testing.T) {
	r := Recipient{Email: "alice@example.com", DID: "did:plc:secret"}
	// The %s verb path is what queue.go actually exercises; we keep the
	// explicit fmt.Sprintf here to pin the verb-driven behavior, not the
	// String() method directly. staticcheck S1025 flags this as
	// unnecessary — it is not, the verb dispatch is the contract under test.
	//lint:ignore S1025 verb dispatch is the contract under test, not String()
	if got := fmt.Sprintf("%s", r); got != "alice@example.com" {
		t.Fatalf("%%s formatted Recipient leaked: got %q, want %q", got, "alice@example.com")
	}
	// Defense in depth: also check the underlying String() method.
	if s := r.String(); strings.Contains(s, "did:") {
		t.Fatalf("String() leaked DID: %q", s)
	}
}

// TestRecipient_UnmarshalJSON_LegacyQuotedObjectBlob pins that a JSON string
// whose contents happen to look like an object (e.g. produced by an older
// service that double-encoded) still lands in Email verbatim. The first-byte
// dispatch in UnmarshalJSON must route on the JSON-level type, not the
// payload contents. Important: this is the load-bearing legacy-compat claim.
func TestRecipient_UnmarshalJSON_LegacyQuotedObjectBlob(t *testing.T) {
	var r Recipient
	raw := []byte(`"{\"email\":\"x@y\"}"`)
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("unmarshal quoted blob: %v", err)
	}
	want := `{"email":"x@y"}`
	if r.Email != want {
		t.Fatalf("Email=%q, want %q (quoted blob should land verbatim in Email)", r.Email, want)
	}
	if r.DID != "" {
		t.Fatalf("DID=%q, want empty", r.DID)
	}
}

// TestRecipient_UnmarshalJSON_EmptyObject pins that {} decodes to a zero
// Recipient without error. Future code may write this when the recipient
// is intentionally unset.
func TestRecipient_UnmarshalJSON_EmptyObject(t *testing.T) {
	var r Recipient
	if err := json.Unmarshal([]byte(`{}`), &r); err != nil {
		t.Fatalf("unmarshal {}: %v", err)
	}
	if !r.IsZero() {
		t.Fatalf("got %+v, want zero", r)
	}
}
