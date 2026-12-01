// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/gorilla/websocket"

	"github.com/comail-atproto/comail-relay/internal/store"
)

// cborEnc is a cached CBOR encoder config, avoiding per-call allocation.
var cborEnc cbor.EncMode

func init() {
	var err error
	cborEnc, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic("cbor enc mode: " + err.Error())
	}
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return true // XRPC endpoints are public
	},
}

// XRPC subscription frame header.
type frameHeader struct {
	Op int    `cbor:"op"`
	T  string `cbor:"t,omitempty"`
}

// subscribeLabels body for #labels frames.
type labelsBody struct {
	Seq    int64       `cbor:"seq"`
	Labels []cborLabel `cbor:"labels"`
}

// cborLabel is the CBOR-encoded label for subscribeLabels wire format.
type cborLabel struct {
	Src string `cbor:"src"`
	URI string `cbor:"uri"`
	Val string `cbor:"val"`
	Cts string `cbor:"cts"`
	Neg bool   `cbor:"neg,omitempty"`
	Sig []byte `cbor:"sig,omitempty"`
	Ver int64  `cbor:"ver"`
}

func storeLabelToCBOR(l store.Label) cborLabel {
	cl := cborLabel{
		Src: l.Src,
		URI: l.URI,
		Val: l.Val,
		Cts: l.Cts,
		Sig: l.Sig,
		Ver: store.LabelVersion,
	}
	if l.Neg {
		cl.Neg = true
	}
	return cl
}

// encodeFrame encodes an XRPC subscription frame (header + body) as CBOR.
func encodeFrame(header frameHeader, body any) ([]byte, error) {
	h, err := cborEnc.Marshal(header)
	if err != nil {
		return nil, err
	}
	b, err := cborEnc.Marshal(body)
	if err != nil {
		return nil, err
	}
	return append(h, b...), nil
}

func (s *Server) handleSubscribeLabels(w http.ResponseWriter, r *http.Request) {
	// Connection limit
	if s.wsConns.Add(1) > maxWebSocketConns {
		s.wsConns.Add(-1)
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}

	cursorStr := r.URL.Query().Get("cursor")
	var cursor int64
	if cursorStr != "" {
		n, err := strconv.ParseInt(cursorStr, 10, 64)
		if err != nil {
			s.wsConns.Add(-1)
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		cursor = n
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.wsConns.Add(-1)
		log.Printf("websocket upgrade: %v", err)
		return
	}
	s.trackConn(conn)
	defer func() {
		s.untrackConn(conn)
		conn.Close()
		s.wsConns.Add(-1)
	}()

	ctx := r.Context()

	// Subscribe before backfill so an insert after the last query wakes the live reader.
	notify := s.store.LabelNotify()

	// Backfill from cursor (capped to prevent unbounded data transfer)
	backfilled := 0
	for backfilled < maxBackfillLabels {
		batch := 100
		if remaining := maxBackfillLabels - backfilled; remaining < batch {
			batch = remaining
		}
		labels, err := s.store.GetLabelsSince(ctx, cursor, batch)
		if err != nil {
			log.Printf("subscribeLabels backfill: %v", err)
			return
		}
		if len(labels) == 0 {
			break
		}
		for _, l := range labels {
			if err := s.writeLabel(conn, l); err != nil {
				return
			}
			cursor = l.Seq
			backfilled++
		}
	}

	// Live tail: wait for label insertion notifications
	fallback := time.NewTicker(30 * time.Second)
	defer fallback.Stop()

	// Read pump to detect client disconnect
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-notify:
			notify = s.store.LabelNotify()
		case <-fallback.C:
		}

		labels, err := s.store.GetLabelsSince(ctx, cursor, 100)
		if err != nil {
			log.Printf("subscribeLabels poll: %v", err)
			return
		}
		for _, l := range labels {
			if err := s.writeLabel(conn, l); err != nil {
				return
			}
			cursor = l.Seq
		}
	}
}

// writeLabel encodes and sends a single label as an XRPC subscription frame.
func (s *Server) writeLabel(conn *websocket.Conn, l store.Label) error {
	frame, err := encodeFrame(
		frameHeader{Op: 1, T: "#labels"},
		labelsBody{
			Seq:    l.Seq,
			Labels: []cborLabel{storeLabelToCBOR(l)},
		},
	)
	if err != nil {
		log.Printf("subscribeLabels encode: %v", err)
		return err
	}
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return conn.WriteMessage(websocket.BinaryMessage, frame)
}
