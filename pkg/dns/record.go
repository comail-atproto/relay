// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// Record is a DNS record with a relative owner name and a TTL in seconds.
type Record struct {
	Name       string `json:"name"`
	RecordType string `json:"recordType"`
	Value      string `json:"value"`
	TTL        int    `json:"ttl,omitempty"`
}

// UnmarshalJSON accepts numeric TTLs and legacy records with quoted TTLs.
func (r *Record) UnmarshalJSON(data []byte) error {
	type raw struct {
		Name       string          `json:"name"`
		RecordType string          `json:"recordType"`
		Value      string          `json:"value"`
		TTL        json.RawMessage `json:"ttl,omitempty"`
	}
	var v raw
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	r.Name = v.Name
	r.RecordType = v.RecordType
	r.Value = v.Value
	if len(v.TTL) == 0 || string(v.TTL) == "null" {
		r.TTL = 0
		return nil
	}
	// Try number first (the common/correct case).
	if err := json.Unmarshal(v.TTL, &r.TTL); err == nil {
		return nil
	}
	// Fall back to quoted string.
	var s string
	if err := json.Unmarshal(v.TTL, &s); err != nil {
		return fmt.Errorf("ttl: expected int or string, got %s", string(v.TTL))
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		r.TTL = 0
		return nil
	}
	r.TTL = n
	return nil
}
