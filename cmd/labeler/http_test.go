// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/server"
	"github.com/comail-atproto/comail-relay/internal/store"

	"github.com/fxamacker/cbor/v2"
	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
)

func TestLabelerHandlerSubscription(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "labels.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := server.New(st, "did:key:zTestLabeler")
	admin := http.NotFoundHandler()
	ts := httptest.NewServer(newLabelerHandler(srv, prometheus.NewRegistry(), admin, admin, admin, admin))
	defer ts.Close()
	insert := func(val string) int64 {
		t.Helper()
		seq, err := st.InsertLabel(context.Background(), &store.Label{
			Src: "did:key:zTestLabeler", URI: "did:plc:test", Val: val,
			Cts: time.Now().UTC().Format(time.RFC3339),
			Sig: []byte("testsig"), RawCBOR: []byte("testraw"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return seq
	}
	first := insert("verified-mail-operator")
	ws, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/xrpc/com.atproto.label.subscribeLabels?cursor=0", nil)
	if err != nil {
		if resp != nil {
			t.Fatalf("subscription returned HTTP %d: %v", resp.StatusCode, err)
		}
		t.Fatal(err)
	}
	defer ws.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %d", resp.StatusCode)
	}
	read := func(seq int64, val string) {
		t.Helper()
		if err := ws.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		kind, frame, err := ws.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind != websocket.BinaryMessage {
			t.Fatalf("message type = %d", kind)
		}
		dec := cbor.NewDecoder(bytes.NewReader(frame))
		var header struct {
			Op int    `cbor:"op"`
			T  string `cbor:"t"`
		}
		var body struct {
			Seq    int64 `cbor:"seq"`
			Labels []struct {
				Val string `cbor:"val"`
			} `cbor:"labels"`
		}
		if err := dec.Decode(&header); err != nil {
			t.Fatal(err)
		}
		if err := dec.Decode(&body); err != nil {
			t.Fatal(err)
		}
		if header.Op != 1 || header.T != "#labels" || body.Seq != seq || len(body.Labels) != 1 || body.Labels[0].Val != val {
			t.Fatalf("unexpected frame: %+v %+v", header, body)
		}
	}
	read(first, "verified-mail-operator")
	read(insert("relay-member"), "relay-member")
}
