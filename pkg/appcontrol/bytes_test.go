// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestBinaryOperationKeepsRawBytesAndEnforcesItsOwnLimit(t *testing.T) {
	server, _ := NewServer("relay", testToken, nil)
	var got []byte
	type metadata struct{ DID string }
	RegisterBytes(server, "Deliver", MaxRequestBytes+64, func(_ context.Context, meta metadata, body []byte) (struct{}, error) {
		if meta.DID != "did:plc:recipient" {
			t.Fatal("recipient changed")
		}
		got = append([]byte(nil), body...)
		return struct{}{}, nil
	})
	wire, err := NewClient(serveUnix(t, server), "relay", testToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	raw := bytes.Repeat([]byte{0, 255, '\r', '\n'}, MaxRequestBytes/4+1)
	if err := wire.CallBytes(t.Context(), "Deliver", metadata{"did:plc:recipient"}, raw, &struct{}{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("message bytes changed")
	}
	got = nil
	if err := wire.CallBytes(t.Context(), "Deliver", metadata{"did:plc:recipient"}, make([]byte, MaxRequestBytes+65), &struct{}{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized payload=%v", err)
	}
	if got != nil {
		t.Fatal("oversized payload reached operation")
	}
}
