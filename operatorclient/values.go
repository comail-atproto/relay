// SPDX-License-Identifier: AGPL-3.0-or-later

package operatorclient

import (
	"context"
	"encoding/json"
)

type arguments struct {
	Arguments []json.RawMessage `json:"arguments"`
}
type values struct {
	Values []json.RawMessage `json:"values"`
}

func encodeValue(value any) (json.RawMessage, error) {
	return json.Marshal(value)
}

func decodeValues(encoded []json.RawMessage, out ...any) error {
	if len(encoded) != len(out) {
		return ErrInvalid
	}
	for i, value := range out {
		if json.Unmarshal(encoded[i], value) != nil {
			return ErrInvalid
		}
	}
	return nil
}

func (c *Client) callValues(ctx context.Context, name string, in []any, out ...any) error {
	request := arguments{Arguments: make([]json.RawMessage, len(in))}
	for i, value := range in {
		encoded, err := encodeValue(value)
		if err != nil {
			return ErrInvalid
		}
		request.Arguments[i] = encoded
	}
	var reply values
	if err := c.Call(ctx, name, request, &reply); err != nil {
		return err
	}
	// Even a write without results must acknowledge an explicit values array.
	if reply.Values == nil {
		return ErrUnavailable
	}
	if err := decodeValues(reply.Values, out...); err != nil {
		return ErrUnavailable
	}
	return nil
}
