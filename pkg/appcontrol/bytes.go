// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"

	"github.com/comail-atproto/comail-relay/pkg/operator"
)

const MaxBinaryRequestBytes = 32 << 20
const maxMetadataBytes = 4096

// RegisterBytes gives a fixed operation its own bounded binary body. Mail
// stays byte-exact and does not pay JSON's base64 expansion. Other operations
// retain the small JSON request limit.
func RegisterBytes[Metadata, Out any](s *Server, name string, limit int64, operation func(context.Context, Metadata, []byte) (Out, error)) {
	if !identifier.MatchString(name) || limit < 1 || limit > MaxBinaryRequestBytes {
		panic("application control: invalid binary operation")
	}
	s.permissions[name] = operator.ActionDestructive
	s.contentTypes[name] = "application/octet-stream"
	s.mux.HandleFunc("/v1/"+s.scope+"/"+name, func(w http.ResponseWriter, r *http.Request) {
		encoded := r.Header.Get("X-Comail-App-Metadata")
		if len(encoded) > base64.RawURLEncoding.EncodedLen(maxMetadataBytes) {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		data, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		var meta Metadata
		if err := decoder.Decode(&meta); err != nil {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			s.fail(w, http.StatusRequestEntityTooLarge, "invalid")
			return
		}
		out, err := operation(r.Context(), meta, body)
		if err != nil {
			s.fail(w, http.StatusConflict, s.errors.encode(err))
			return
		}
		writeOperationResult(s, w, out)
	})
}

func (c *Client) CallBytes(ctx context.Context, name string, metadata any, body []byte, out any) error {
	if len(body) > MaxBinaryRequestBytes {
		return ErrInvalid
	}
	encoded, err := json.Marshal(metadata)
	if err != nil || len(encoded) > maxMetadataBytes {
		return ErrInvalid
	}
	req, err := c.newRequest(ctx, name, "application/octet-stream", body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Comail-App-Metadata", base64.RawURLEncoding.EncodeToString(encoded))
	return c.readResponse(ctx, req, out)
}
