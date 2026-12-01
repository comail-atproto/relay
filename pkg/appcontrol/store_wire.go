// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

//go:generate go run ../../internal/cmd/genappcontrol

import (
	"context"
	"encoding/json"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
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
	if err := decodeValues(reply.Values, out...); err != nil {
		return ErrUnavailable
	}
	return nil
}

func resultValues(out ...any) (values, error) {
	result := values{Values: make([]json.RawMessage, len(out))}
	for i, value := range out {
		encoded, err := encodeValue(redactReadValue(value))
		if err != nil {
			return values{}, ErrInternal
		}
		result.Values[i] = encoded
	}
	return result, nil
}

func redactDomain(domain relaystore.MemberDomain) relaystore.MemberDomain {
	domain.APIKeyHash, domain.DKIMRSAPriv, domain.DKIMEdPriv = nil, nil, nil
	return domain
}

// Read models preserve the fields needed by application handlers without
// exporting DKIM private keys, webhook keys, or authentication token hashes.
// Copies avoid modifying store-owned values or another request's data.
func redactReadValue(value any) any {
	switch typed := value.(type) {
	case *relaystore.Member:
		if typed == nil {
			return typed
		}
		copy := *typed
		copy.EmailVerifyToken = ""
		return &copy
	case []relaystore.MemberWithDomainSummary:
		copy := append([]relaystore.MemberWithDomainSummary(nil), typed...)
		for i := range copy {
			copy[i].EmailVerifyToken = ""
		}
		return copy
	case *relaystore.MemberDomain:
		if typed == nil {
			return typed
		}
		copy := redactDomain(*typed)
		return &copy
	case []relaystore.MemberDomain:
		copy := append([]relaystore.MemberDomain(nil), typed...)
		for i := range copy {
			copy[i] = redactDomain(copy[i])
		}
		return copy
	case []*relaystore.WebhookEndpoint:
		copy := make([]*relaystore.WebhookEndpoint, len(typed))
		for i, endpoint := range typed {
			if endpoint != nil {
				entry := *endpoint
				entry.Secret = ""
				copy[i] = &entry
			}
		}
		return copy
	case []relaystore.Notification:
		copy := append([]relaystore.Notification(nil), typed...)
		for i := range copy {
			copy[i].Payload = nil
		}
		return copy
	default:
		return value
	}
}
